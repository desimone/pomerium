package proxy

import (
	"context"
	"net/http"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/handlers/webauthn"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
	webauthnlib "github.com/pomerium/webauthn"
	"google.golang.org/protobuf/proto"
)

func (p *Proxy) getSession(ctx context.Context, sessionID string) (s *session.Session, isImpersonated bool, err error) {
	isImpersonated = false
	s, err = storage.GetDataBrokerMessage[session.Session](ctx, sessionID, 0)
	if s.GetImpersonateSessionId() != "" {
		s, err = storage.GetDataBrokerMessage[session.Session](ctx, s.GetImpersonateSessionId(), 0)
		isImpersonated = true
	}
	return s, isImpersonated, err
}

func (p *Proxy) getUser(ctx context.Context, userID string) (*user.User, error) {
	return storage.GetDataBrokerMessage[user.User](ctx, userID, 0)
}

func (p *Proxy) getUserInfoData(r *http.Request) handlers.UserInfoData {
	cfg := p.currentConfig.Load()
	state := p.state.Load()

	data := handlers.UserInfoData{
		BrandingOptions: cfg.Options.BrandingOptions,
	}

	if p.sessions != nil {
		if s, err := state.incomingIDPTokenSessionCreator.CreateSession(r.Context(), cfg, nil, r); err == nil {
			if v, verr := p.sessions.ByID(r.Context(), s.GetId(), 0); verr == nil {
				data.Session = v.Session
				data.User = v.User
				data.IsImpersonated = false
			} else {
				data.Session = s
				data.User = &user.User{Id: s.GetUserId()}
			}
		}
	} else if !cfg.Options.LegacyDataBrokerDisabled() && state.dataBrokerClient != nil {
		if s, err := state.incomingIDPTokenSessionCreator.CreateSession(r.Context(), cfg, nil, r); err == nil {
			data.Session = s
			data.IsImpersonated = false

			data.User, err = p.getUser(r.Context(), data.Session.GetUserId())
			if err != nil {
				data.User = &user.User{Id: data.Session.GetUserId()}
			}
		}
	}

	ss, err := p.state.Load().sessionStore.ReadSessionHandle(r)
	if err == nil {
		if p.sessions != nil {
			if v, serr := p.sessions.Get(r.Context(), ss); serr == nil {
				data.Session = v.Session
				data.User = v.User
				if sid := v.Session.GetImpersonateSessionId(); sid != "" {
					if imp, ierr := p.sessions.ByID(r.Context(), sid, 1); ierr == nil {
						data.Session = imp.Session
						data.User = imp.User
						data.IsImpersonated = true
					}
				}
				if p.devices != nil && data.User != nil && data.User.GetId() != "" {
					if ids, derr := p.devices.GetUserDeviceCredentialIDs(r.Context(), data.User.GetId()); derr == nil && len(ids) > 0 {
						u := proto.CloneOf(data.User)
						u.DeviceCredentialIds = ids
						data.User = u
					}
				}
				if p.records != nil && data.Session != nil && data.Session.GetUserId() != "" {
					var du directory.User
					if derr := p.records.LookupJSON(r.Context(), directory.UserRecordType, data.Session.GetUserId(), &du); derr == nil {
						data.DirectoryUser = &du
						for _, gid := range du.GroupIDs {
							var dg directory.Group
							if gerr := p.records.LookupJSON(r.Context(), directory.GroupRecordType, gid, &dg); gerr == nil {
								data.DirectoryGroups = append(data.DirectoryGroups, &dg)
							}
						}
					}
				}
			} else {
				data.Session = session.New(ss.IdentityProviderId, ss.Id)
				data.User = &user.User{Id: ss.UserId}
			}
		} else {
			data.Session, data.IsImpersonated, err = p.getSession(r.Context(), ss.Id)
			if err != nil {
				data.Session = session.New(ss.IdentityProviderId, ss.Id)
			}

			data.User, err = p.getUser(r.Context(), data.Session.GetUserId())
			if err != nil {
				data.User = &user.User{Id: data.Session.GetUserId()}
			}
		}
	}

	if state.dataBrokerClient != nil || p.devices != nil {
		data.WebAuthnCreationOptions, data.WebAuthnRequestOptions, _ = p.webauthn.GetOptions(r)
	}
	data.WebAuthnURL = urlutil.WebAuthnURL(r, urlutil.GetAbsoluteURL(r), state.sharedKey, r.URL.Query())
	data.RuntimeFlags = map[string]bool{
		"routes_portal": cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagRoutesPortal),
		"mcp":           cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP),
	}
	if !cfg.Options.LegacyDataBrokerDisabled() {
		p.fillEnterpriseUserInfoData(r.Context(), &data)
	}
	return data
}

func (p *Proxy) fillEnterpriseUserInfoData(ctx context.Context, data *handlers.UserInfoData) {
	record, _ := storage.GetDataBrokerRecord(ctx, "type.googleapis.com/pomerium.config.Config", "dashboard-settings", 0)
	data.IsEnterprise = record != nil
	if !data.IsEnterprise {
		return
	}

	data.DirectoryUser, _ = storage.GetDataBrokerObjectViaJSON[directory.User](ctx, directory.UserRecordType, data.Session.GetUserId(), 0)
	if data.DirectoryUser != nil {
		for _, groupID := range data.DirectoryUser.GroupIDs {
			directoryGroup, _ := storage.GetDataBrokerObjectViaJSON[directory.Group](ctx, directory.GroupRecordType, groupID, 0)
			if directoryGroup != nil {
				data.DirectoryGroups = append(data.DirectoryGroups, directoryGroup)
			}
		}
	}
}

func (p *Proxy) getWebauthnState(r *http.Request) (*webauthn.State, error) {
	options := p.currentConfig.Load().Options
	state := p.state.Load()

	ss, err := p.state.Load().sessionStore.ReadSessionHandle(r)
	if err != nil {
		return nil, err
	}

	var (
		s *session.Session
		u *user.User
	)
	if p.sessions != nil {
		v, serr := p.sessions.Get(r.Context(), ss)
		if serr != nil {
			return nil, serr
		}
		s = v.Session
		u = v.User
	} else {
		s, _, err = p.getSession(r.Context(), ss.Id)
		if err != nil {
			return nil, err
		}
	}

	authenticateURL, err := options.GetAuthenticateURL()
	if err != nil {
		return nil, err
	}

	internalAuthenticateURL, err := options.GetInternalAuthenticateURL()
	if err != nil {
		return nil, err
	}

	var rp *webauthnlib.RelyingParty
	if p.devices != nil {
		rp = webauthnlib.NewRelyingParty("https://"+webauthnutil.GetEffectiveDomain(r), p.devices)
	} else {
		rp = webauthnutil.GetRelyingParty(r, state.dataBrokerClient)
	}

	return &webauthn.State{
		AuthenticateURL:         authenticateURL,
		InternalAuthenticateURL: internalAuthenticateURL,
		SharedKey:               state.sharedKey,
		Client:                  state.dataBrokerClient,
		Devices:                 p.devices,
		Sessions:                p.sessions,
		User:                    u,
		Session:                 s,
		SessionHandle:           ss,
		SessionStore:            state.sessionStore,
		RelyingParty:            rp,
		BrandingOptions:         options.BrandingOptions,
	}, nil
}

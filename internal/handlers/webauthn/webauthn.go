// Package webauthn contains handlers for the WebAuthn flow in authenticate.
package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/middleware"
	"github.com/pomerium/pomerium/internal/sessions"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
	"github.com/pomerium/pomerium/ui"
	"github.com/pomerium/webauthn"
	"google.golang.org/protobuf/proto"
)

const maxAuthenticateResponses = 5

var (
	errMissingDeviceCredentialID = httputil.NewError(http.StatusBadRequest, errors.New(
		urlutil.QueryDeviceCredentialID+" is a required parameter"))
	errMissingDeviceType = httputil.NewError(http.StatusBadRequest, errors.New(
		urlutil.QueryDeviceType+" is a required parameter"))
	errMissingRedirectURI = httputil.NewError(http.StatusBadRequest, errors.New(
		urlutil.QueryRedirectURI+" is a required parameter"))
	errInvalidDeviceCredential = httputil.NewError(http.StatusBadRequest, errors.New(
		"invalid device credential"))
)

// State is the state needed by the Handler to handle requests.
type State struct {
	AuthenticateURL         *url.URL
	InternalAuthenticateURL *url.URL
	Client                  databroker.DataBrokerServiceClient
	Devices                 *statecas.DeviceStore
	Sessions                *statecas.SessionCache
	User                    *user.User
	RelyingParty            *webauthn.RelyingParty
	Session                 *session.Session
	SessionHandle           *session.Handle
	SessionStore            sessions.HandleWriter
	SharedKey               []byte
	BrandingOptions         httputil.BrandingOptions
}

// A StateProvider provides state for the handler.
type StateProvider = func(*http.Request) (*State, error)

// Handler is the WebAuthn device handler.
type Handler struct {
	getState StateProvider
}

// New creates a new Handler.
func New(getState StateProvider) *Handler {
	return &Handler{
		getState: getState,
	}
}

// GetOptions returns the creation and request options for WebAuthn.
func (h *Handler) GetOptions(r *http.Request) (
	creationOptions *webauthn.PublicKeyCredentialCreationOptions,
	requestOptions *webauthn.PublicKeyCredentialRequestOptions,
	err error,
) {
	state, err := h.getState(r)
	if err != nil {
		return nil, nil, err
	}

	return h.getOptions(r, state, webauthnutil.DefaultDeviceType)
}

// ServeHTTP serves the HTTP handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	httputil.HandlerFunc(h.handle).ServeHTTP(w, r)
}

func (h *Handler) getOptions(r *http.Request, state *State, deviceTypeParam string) (
	creationOptions *webauthn.PublicKeyCredentialCreationOptions,
	requestOptions *webauthn.PublicKeyCredentialRequestOptions,
	err error,
) {
	if state == nil || (state.Client == nil && state.Devices == nil) {
		return nil, nil, nil
	}
	// get the user information
	u, err := getUserRecord(r.Context(), state)
	if err != nil {
		return nil, nil, err
	}

	// get the device credentials
	knownDeviceCredentials, err := getKnownDeviceCredentials(r.Context(), state, u.GetDeviceCredentialIds()...)
	if err != nil {
		return nil, nil, err
	}

	// get the stored device type
	deviceType := getDeviceType(r.Context(), state, deviceTypeParam)

	creationOptions = webauthnutil.GenerateCreationOptions(r, state.SharedKey, deviceType, u)
	requestOptions = webauthnutil.GenerateRequestOptions(r, state.SharedKey, deviceType, knownDeviceCredentials)
	return creationOptions, requestOptions, nil
}

func (h *Handler) handle(w http.ResponseWriter, r *http.Request) error {
	s, err := h.getState(r)
	if err != nil {
		return err
	}

	err = middleware.ValidateRequestURL(
		urlutil.GetExternalRequest(s.InternalAuthenticateURL, s.AuthenticateURL, r),
		s.SharedKey,
	)
	if err != nil {
		return err
	}

	switch {
	case r.Method == http.MethodGet:
		return h.handleView(w, r, s)
	case r.FormValue("action") == "authenticate":
		return h.handleAuthenticate(w, r, s)
	case r.FormValue("action") == "register":
		return h.handleRegister(w, r, s)
	case r.FormValue("action") == "unregister":
		return h.handleUnregister(w, r, s)
	}

	return httputil.NewError(http.StatusNotFound, errors.New(http.StatusText(http.StatusNotFound)))
}

func (h *Handler) handleAuthenticate(w http.ResponseWriter, r *http.Request, state *State) error {
	ctx := r.Context()

	deviceTypeParam := r.FormValue(urlutil.QueryDeviceType)
	if deviceTypeParam == "" {
		return errMissingDeviceType
	}

	redirectURIParam := r.FormValue(urlutil.QueryRedirectURI)
	if redirectURIParam == "" {
		return errMissingRedirectURI
	}

	responseParam := r.FormValue("authenticate_response")
	var credential webauthn.PublicKeyAssertionCredential
	err := json.Unmarshal([]byte(responseParam), &credential)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, errors.New("invalid authenticate response"))
	}
	credentialJSON, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	// Set the UserHandle which won't typically be filled in by the client
	credential.Response.UserHandle = webauthnutil.GetUserEntityID(state.Session.GetUserId())

	// get the user information
	u, err := getUserRecord(ctx, state)
	if err != nil {
		return fmt.Errorf("error retrieving user record: %w", err)
	}

	// get the stored device type
	deviceType := getDeviceType(ctx, state, deviceTypeParam)

	// get the device credentials
	knownDeviceCredentials, err := getKnownDeviceCredentials(ctx, state, u.GetDeviceCredentialIds()...)
	if err != nil {
		return fmt.Errorf("error retrieving webauthn known device credentials: %w", err)
	}

	requestOptions, err := webauthnutil.GetRequestOptionsForCredential(
		r,
		state.SharedKey,
		deviceType,
		knownDeviceCredentials,
		&credential,
	)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid register options: %w", err))
	}

	serverCredential, err := state.RelyingParty.VerifyAuthenticationCeremony(
		ctx,
		requestOptions,
		&credential,
	)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("error verifying registration: %w", err))
	}

	// store the authenticate response
	for _, deviceCredential := range knownDeviceCredentials {
		webauthnCredential := deviceCredential.GetWebauthn()
		if webauthnCredential == nil {
			continue
		}

		if !bytes.Equal(webauthnCredential.Id, serverCredential.ID) {
			continue
		}

		// add the response to the list and cap it, removing the oldest responses
		webauthnCredential.AuthenticateResponse = append(webauthnCredential.AuthenticateResponse, credentialJSON)
		for len(webauthnCredential.AuthenticateResponse) > maxAuthenticateResponses {
			webauthnCredential.AuthenticateResponse = webauthnCredential.AuthenticateResponse[1:]
		}

		// store the updated device credential
		err = putDeviceCredential(ctx, state, deviceCredential)
		if err != nil {
			return err
		}
	}

	// update the session
	state.Session.DeviceCredentials = append(state.Session.DeviceCredentials, &session.Session_DeviceCredential{
		TypeId: deviceType.GetId(),
		Credential: &session.Session_DeviceCredential_Id{
			Id: webauthnutil.GetDeviceCredentialID(serverCredential.ID),
		},
	})
	return h.saveSessionAndRedirect(w, r, state, redirectURIParam)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request, state *State) error {
	ctx := r.Context()

	deviceTypeParam := r.FormValue(urlutil.QueryDeviceType)
	if deviceTypeParam == "" {
		return errMissingDeviceType
	}

	redirectURIParam := r.FormValue(urlutil.QueryRedirectURI)
	if redirectURIParam == "" {
		return errMissingRedirectURI
	}

	responseParam := r.FormValue("register_response")
	var credential webauthn.PublicKeyCreationCredential
	err := json.Unmarshal([]byte(responseParam), &credential)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, errors.New("invalid register response"))
	}
	credentialJSON, err := json.Marshal(credential)
	if err != nil {
		return err
	}

	// get the user information
	u, err := getUserRecord(ctx, state)
	if err != nil {
		return fmt.Errorf("error retrieving user record: %w", err)
	}

	// get the stored device type
	deviceType := getDeviceType(ctx, state, deviceTypeParam)

	creationOptions, err := webauthnutil.GetCreationOptionsForCredential(
		r,
		state.SharedKey,
		deviceType,
		u,
		&credential,
	)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid register options: %w", err))
	}
	creationOptionsJSON, err := json.Marshal(creationOptions)
	if err != nil {
		return err
	}

	serverCredential, err := state.RelyingParty.VerifyRegistrationCeremony(
		ctx,
		creationOptions,
		&credential,
	)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("error verifying registration: %w", err))
	}

	deviceCredentialID := webauthnutil.GetDeviceCredentialID(serverCredential.ID)

	// Load and validate the enrollment without finalizing EnrolledAt yet, so a
	// transient failure while persisting the credential or user index does not
	// burn the enrollment token before a retry can complete the same enrollment.
	deviceEnrollment, err := loadOrPrepareDeviceEnrollment(ctx, r, state, deviceType.GetId(), deviceCredentialID, u)
	if err != nil {
		return err
	}

	// save the credential
	deviceCredential := &device.Credential{
		Id:           deviceCredentialID,
		TypeId:       deviceType.GetId(),
		EnrollmentId: deviceEnrollment.GetId(),
		UserId:       u.GetId(),
		Specifier: &device.Credential_Webauthn{
			Webauthn: &device.Credential_WebAuthn{
				Id:        serverCredential.ID,
				PublicKey: serverCredential.PublicKey,

				RegisterOptions:  creationOptionsJSON,
				RegisterResponse: credentialJSON,
			},
		},
	}
	err = putDeviceCredential(ctx, state, deviceCredential)
	if err != nil {
		return err
	}

	// save the user
	u.AddDeviceCredentialID(deviceCredential.GetId())
	if state.Devices != nil {
		err = state.Devices.AddUserDeviceCredentialID(ctx, u.GetId(), deviceCredential.GetId())
	} else {
		_, err = databroker.Put(ctx, state.Client, u)
	}
	if err != nil {
		return err
	}

	if err := finalizeDeviceEnrollment(ctx, r, state, deviceEnrollment, deviceCredentialID); err != nil {
		return err
	}

	// update the session idempotently so retries do not duplicate the credential entry
	hasCred := false
	for _, existing := range state.Session.GetDeviceCredentials() {
		if existing.GetTypeId() == deviceType.GetId() && existing.GetId() == deviceCredentialID {
			hasCred = true
			break
		}
	}
	if !hasCred {
		state.Session.DeviceCredentials = append(state.Session.DeviceCredentials, &session.Session_DeviceCredential{
			TypeId: deviceType.GetId(),
			Credential: &session.Session_DeviceCredential_Id{
				Id: deviceCredentialID,
			},
		})
	}

	return h.saveSessionAndRedirect(w, r, state, redirectURIParam)
}

func (h *Handler) handleUnregister(w http.ResponseWriter, r *http.Request, state *State) error {
	ctx := r.Context()

	// get the user information
	u, err := getUserRecord(ctx, state)
	if err != nil {
		return err
	}

	deviceCredentialID := r.FormValue(urlutil.QueryDeviceCredentialID)
	if deviceCredentialID == "" {
		return errMissingDeviceCredentialID
	}

	// ensure we only allow removing a device credential the user owns
	if !u.HasDeviceCredentialID(deviceCredentialID) {
		return errInvalidDeviceCredential
	}

	// delete the credential
	deviceCredential, err := deleteDeviceCredential(ctx, state, deviceCredentialID)
	if err != nil {
		return err
	}

	// delete the corresponding enrollment
	if err = deleteDeviceEnrollment(ctx, state, deviceCredential.GetEnrollmentId()); err != nil {
		return err
	}

	// remove the credential from the user
	u.RemoveDeviceCredentialID(deviceCredentialID)
	if state.Devices != nil {
		err = state.Devices.RemoveUserDeviceCredentialID(ctx, u.GetId(), deviceCredentialID)
	} else {
		_, err = databroker.Put(ctx, state.Client, u)
	}
	if err != nil {
		return err
	}

	// remove the credential from the session
	state.Session.RemoveDeviceCredentialID(deviceCredentialID)
	return h.saveSessionAndRedirect(w, r, state, urlutil.GetAbsoluteURL(r).ResolveReference(&url.URL{
		Path: endpoints.PathPomeriumDashboard,
	}).String())
}

func (h *Handler) handleView(w http.ResponseWriter, r *http.Request, state *State) error {
	deviceTypeParam := r.FormValue(urlutil.QueryDeviceType)
	if deviceTypeParam == "" {
		return errMissingDeviceType
	}

	creationOptions, requestOptions, err := h.getOptions(r, state, deviceTypeParam)
	if err != nil {
		return err
	}

	m := map[string]any{
		"creationOptions": creationOptions,
		"requestOptions":  requestOptions,
		"selfUrl":         r.URL.String(),
	}
	httputil.AddBrandingOptionsToMap(m, state.BrandingOptions)
	return ui.ServePage(w, r, "WebAuthnRegistration", "Device Registration", m)
}

func (h *Handler) saveSessionAndRedirect(w http.ResponseWriter, r *http.Request, state *State, rawRedirectURI string) error {
	if state.Sessions != nil {
		creds := state.Session.GetDeviceCredentials()
		if _, err := state.Sessions.Update(r.Context(), state.SessionHandle, state.Session.GetId(), func(s *session.Session, u *user.User) error {
			s.DeviceCredentials = creds
			if state.Devices != nil && u != nil {
				if ids, err := state.Devices.GetUserDeviceCredentialIDs(r.Context(), s.GetUserId()); err == nil {
					u.DeviceCredentialIds = ids
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if err := state.SessionStore.WriteSessionHandle(w, state.SessionHandle); err != nil {
			return err
		}
		httputil.Redirect(w, r, rawRedirectURI, http.StatusFound)
		return nil
	}

	fm, err := fieldmaskpb.New(state.Session, "device_credentials")
	if err != nil {
		return fmt.Errorf("internal error: %w", err)
	}

	// save the session to the databroker
	res, err := session.Patch(r.Context(), state.Client, state.Session, fm)
	if err != nil {
		return err
	}

	// add databroker versions to the session cookie and save
	state.SessionHandle.DatabrokerServerVersion = new(res.GetServerVersion())
	state.SessionHandle.DatabrokerRecordVersion = new(res.GetRecord().GetVersion())
	err = state.SessionStore.WriteSessionHandle(w, state.SessionHandle)
	if err != nil {
		return err
	}

	httputil.Redirect(w, r, rawRedirectURI, http.StatusFound)
	return nil
}

func getUserRecord(ctx context.Context, state *State) (*user.User, error) {
	if state.Devices != nil {
		var u *user.User
		if state.User != nil {
			u = proto.CloneOf(state.User)
		} else {
			u = &user.User{Id: state.Session.GetUserId()}
		}
		ids, err := state.Devices.GetUserDeviceCredentialIDs(ctx, u.GetId())
		if err != nil {
			return nil, err
		}
		u.DeviceCredentialIds = ids
		return u, nil
	}
	return user.Get(ctx, state.Client, state.Session.GetUserId())
}

func getDeviceType(ctx context.Context, state *State, deviceTypeID string) *device.Type {
	if state.Devices != nil {
		dt, err := state.Devices.GetDeviceType(ctx, deviceTypeID)
		if err == nil && dt != nil {
			return dt
		}
		return webauthnutil.PredefinedDeviceType(deviceTypeID)
	}
	return webauthnutil.GetDeviceType(ctx, state.Client, deviceTypeID)
}

func putDeviceCredential(ctx context.Context, state *State, cred *device.Credential) error {
	if state.Devices != nil {
		return state.Devices.PutDeviceCredential(ctx, cred)
	}
	return device.PutCredential(ctx, state.Client, cred)
}

func deleteDeviceCredential(ctx context.Context, state *State, id string) (*device.Credential, error) {
	if state.Devices != nil {
		return state.Devices.DeleteDeviceCredential(ctx, id)
	}
	return device.DeleteCredential(ctx, state.Client, id)
}

func deleteDeviceEnrollment(ctx context.Context, state *State, id string) error {
	if state.Devices != nil {
		_, err := state.Devices.DeleteDeviceEnrollment(ctx, id)
		if errors.Is(err, statecas.ErrNotFound) {
			return nil
		}
		return err
	}
	_, err := device.DeleteEnrollment(ctx, state.Client, id)
	return err
}

func getKnownDeviceCredentials(
	ctx context.Context,
	state *State,
	deviceCredentialIDs ...string,
) ([]*device.Credential, error) {
	var knownDeviceCredentials []*device.Credential
	for _, deviceCredentialID := range deviceCredentialIDs {
		var (
			deviceCredential *device.Credential
			err              error
		)
		if state.Devices != nil {
			deviceCredential, err = state.Devices.GetDeviceCredential(ctx, deviceCredentialID)
			if errors.Is(err, statecas.ErrNotFound) {
				continue
			}
		} else {
			deviceCredential, err = device.GetCredential(ctx, state.Client, deviceCredentialID)
			if status.Code(err) == codes.NotFound {
				// ignore missing devices
				continue
			}
		}
		if err != nil {
			return nil, httputil.NewError(http.StatusInternalServerError,
				fmt.Errorf("error retrieving device credential: %w", err))
		}
		knownDeviceCredentials = append(knownDeviceCredentials, deviceCredential)
	}
	return knownDeviceCredentials, nil
}

func loadOrPrepareDeviceEnrollment(
	ctx context.Context,
	r *http.Request,
	state *State,
	deviceTypeID string,
	deviceCredentialID string,
	u *user.User,
) (*device.Enrollment, error) {
	enrollmentTokenParam := r.FormValue(urlutil.QueryEnrollmentToken)
	if enrollmentTokenParam == "" {
		// create a new enrollment
		return &device.Enrollment{
			Id:     uuid.New().String(),
			TypeId: deviceTypeID,
			UserId: u.GetId(),
		}, nil
	}

	// use an existing enrollment
	deviceEnrollmentID, err := webauthnutil.ParseAndVerifyEnrollmentToken(state.SharedKey, enrollmentTokenParam)
	if err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid enrollment token: %w", err))
	}

	var deviceEnrollment *device.Enrollment
	if state.Devices != nil {
		deviceEnrollment, err = state.Devices.ClaimDeviceEnrollment(ctx, deviceEnrollmentID, deviceTypeID, u.GetId(), deviceCredentialID)
		switch {
		case errors.Is(err, statecas.ErrDeviceEnrollmentWrongType):
			return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: wrong device type"))
		case errors.Is(err, statecas.ErrDeviceEnrollmentWrongUser):
			return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: wrong user id"))
		case errors.Is(err, statecas.ErrDeviceEnrollmentAlreadyUsed):
			return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: already used for existing credential"))
		case err != nil:
			return nil, err
		}
		return deviceEnrollment, nil
	}

	deviceEnrollment, err = device.GetEnrollment(ctx, state.Client, deviceEnrollmentID)
	if err != nil {
		return nil, err
	}

	if deviceEnrollment.GetTypeId() != deviceTypeID {
		return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: wrong device type"))
	}

	if deviceEnrollment.GetUserId() != u.GetId() {
		return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: wrong user id"))
	}

	if deviceEnrollment.GetEnrolledAt().IsValid() && deviceEnrollment.GetCredentialId() != deviceCredentialID {
		return nil, httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: already used for existing credential"))
	}

	return deviceEnrollment, nil
}

func finalizeDeviceEnrollment(
	ctx context.Context,
	r *http.Request,
	state *State,
	deviceEnrollment *device.Enrollment,
	deviceCredentialID string,
) error {
	if deviceEnrollment.GetEnrolledAt().IsValid() && deviceEnrollment.GetCredentialId() == deviceCredentialID {
		return nil
	}
	if state.Devices != nil && r.FormValue(urlutil.QueryEnrollmentToken) != "" {
		_, err := state.Devices.FinalizeDeviceEnrollment(
			ctx,
			deviceEnrollment.GetId(),
			deviceCredentialID,
			r.UserAgent(),
			httputil.GetClientIPAddress(r),
		)
		if errors.Is(err, statecas.ErrDeviceEnrollmentAlreadyUsed) {
			return httputil.NewError(http.StatusForbidden, fmt.Errorf("invalid enrollment token: already used for existing credential"))
		}
		return err
	}
	deviceEnrollment.CredentialId = deviceCredentialID
	deviceEnrollment.EnrolledAt = timestamppb.Now()
	deviceEnrollment.UserAgent = r.UserAgent()
	deviceEnrollment.IpAddress = httputil.GetClientIPAddress(r)

	if state.Devices != nil {
		return state.Devices.PutDeviceEnrollment(ctx, deviceEnrollment)
	}
	return device.PutEnrollment(ctx, state.Client, deviceEnrollment)
}

package tenancy

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var ErrNoDevice = errors.New("tenancy: request has no authenticated device")

// Device is an authenticated agent.
//
// Deliberately a separate type from Principal, stored under a separate context
// key. A device and a console user are not interchangeable: an agent must never
// satisfy a check written for a human, and a console session must never be able
// to fetch a policy bundle as if it were an endpoint. Keeping them distinct
// makes that a compile error rather than a judgement call in each handler.
type Device struct {
	TenantID uuid.UUID
	DeviceID uuid.UUID
	// CertNotAfter drives the renewal hint sent back on every response.
	CertNotAfter time.Time
	// CertSerial identifies the exact certificate presented, so revoking one
	// credential does not require revoking the device.
	CertSerial string
}

func (d Device) Valid() bool {
	return d.TenantID != uuid.Nil && d.DeviceID != uuid.Nil
}

type deviceContextKey struct{}

// WithDevice attaches an authenticated device. Called by the agent API's mTLS
// middleware and nowhere else.
func WithDevice(ctx context.Context, d Device) context.Context {
	return context.WithValue(ctx, deviceContextKey{}, d)
}

// DeviceFromContext returns the authenticated device, or ErrNoDevice.
func DeviceFromContext(ctx context.Context) (Device, error) {
	d, ok := ctx.Value(deviceContextKey{}).(Device)
	if !ok || !d.Valid() {
		return Device{}, ErrNoDevice
	}
	return d, nil
}

// DeviceTenantID returns the tenant to scope agent queries to.
//
// As with TenantID, there is no uuid.Nil fallback: an unauthenticated agent
// request cannot produce a query with no tenant.
func DeviceTenantID(ctx context.Context) (uuid.UUID, error) {
	d, err := DeviceFromContext(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	return d.TenantID, nil
}

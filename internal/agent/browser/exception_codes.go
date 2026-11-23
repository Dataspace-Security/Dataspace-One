package browser

// Approved exceptions, as the person sees them.
//
// Two things the extension can ask that are about exceptions rather than
// content, both answered from what the agent already holds, with no network:
//
//   - KindExceptionCode: "Enter an exception code" on the block panel. The
//     person types the one-time code an administrator read them; the agent
//     verifies it offline (internal/exceptioncode) and, if it is genuine,
//     unused and unexpired, applies the exception until its expiry.
//   - KindNotices: the outcome of an exception request, once. The agent's
//     background loop learns of decisions in the device's signed exceptions
//     document; the extension asks on the next page the person opens, and is
//     told "approved until ..." or "declined" once.
//
// The browser package holds no exceptions itself and makes no network call:
// both go through ExceptionDesk, which the agent implements.

// ExceptionDesk is what the agent offers the browser channel about
// exceptions. Nil means the feature is not wired, and both kinds answer that
// nothing is available.
type ExceptionDesk interface {
	// RedeemCode checks and applies a typed code, and says what to tell the
	// person.
	RedeemCode(code string) (message string, granted bool)
	// TakeNotices returns, once, what the person should be told.
	TakeNotices() []ExceptionNotice
}

// ExceptionNotice is one thing to tell the person about their exceptions.
type ExceptionNotice struct {
	// Status is "approved" or "denied".
	Status  string `json:"status"`
	Message string `json:"message"`
}

// MaxExceptionCodeBytes bounds what a code request may carry. A code is
// twelve characters; a little slack for separators and spaces.
const MaxExceptionCodeBytes = 64

// redeemCode answers a KindExceptionCode request.
func (s *Server) redeemCode(req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonExceptionCodeRefused}
	if s.opt.Exceptions == nil {
		resp.Message = "This device cannot check exception codes."
		return resp
	}
	if req.ExceptionCode == "" || len(req.ExceptionCode) > MaxExceptionCodeBytes {
		resp.Message = "Enter the code exactly as your administrator gave it."
		return resp
	}
	msg, ok := s.opt.Exceptions.RedeemCode(req.ExceptionCode)
	if ok {
		resp.Reason = ReasonExceptionGranted
	}
	resp.Message = msg
	return resp
}

// exceptionNotices answers a KindNotices request.
func (s *Server) exceptionNotices(req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonNotices}
	if s.opt.Exceptions != nil {
		resp.Notices = s.opt.Exceptions.TakeNotices()
	}
	return resp
}

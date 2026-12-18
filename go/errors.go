package decaf448

import "fmt"

// ErrorCode identifies the specific Decaf448 validation or encoding failure.
type ErrorCode string

const (
	CodeInvalidScalar    ErrorCode = "INVALID_SCALAR"
	CodeInvalidElement   ErrorCode = "INVALID_ELEMENT"
	CodeInvalidSecretKey ErrorCode = "INVALID_SECRET_KEY"
	CodeInvalidPublicKey ErrorCode = "INVALID_PUBLIC_KEY"
	CodeInvalidTweak     ErrorCode = "INVALID_TWEAK"
	CodeInvalidLength    ErrorCode = "INVALID_LENGTH"
	CodeInvalidHex       ErrorCode = "INVALID_HEX"
)

// Error represents a typed failure returned by Decaf448 operations.
//
// Error values match sentinel errors (such as ErrInvalidScalar or
// ErrInvalidLength) via errors.Is by comparing Code, while preserving
// contextual details (Message, Expected, Actual) for errors.As callers.
type Error struct {
	Code     ErrorCode
	Message  string
	Expected int
	Actual   int
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return e.Message
	}
	return string(e.Code)
}

// Is matches another *Error with the same ErrorCode so errors.Is works across
// sentinel errors and detailed error instances.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || e == nil || t == nil {
		return false
	}
	return e.Code == t.Code
}

// Sentinel errors for errors.Is checks.
var (
	ErrInvalidScalar    = &Error{Code: CodeInvalidScalar, Message: "invalid canonical Decaf448 scalar (expected value in [0, l - 1])"}
	ErrInvalidElement   = &Error{Code: CodeInvalidElement, Message: "invalid canonical RFC 9496 Decaf448 element encoding"}
	ErrInvalidSecretKey = &Error{Code: CodeInvalidSecretKey, Message: "invalid Decaf448 secret key (expected canonical non-zero scalar in [1, l - 1])"}
	ErrInvalidPublicKey = &Error{Code: CodeInvalidPublicKey, Message: "invalid Decaf448 public key (expected canonical non-identity group element)"}
	ErrInvalidTweak     = &Error{Code: CodeInvalidTweak, Message: "invalid Decaf448 tweak (expected canonical scalar in [0, l - 1])"}
	ErrInvalidLength    = &Error{Code: CodeInvalidLength, Message: "invalid byte length"}
	ErrInvalidHex       = &Error{Code: CodeInvalidHex, Message: "invalid hexadecimal string"}
)

// NewError constructs a typed *Error with a custom message.
func NewError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

// InvalidLengthError constructs an ErrInvalidLength error recording expected and actual byte counts.
func InvalidLengthError(expected, actual int) *Error {
	return &Error{
		Code:     CodeInvalidLength,
		Message:  fmt.Sprintf("invalid byte length: expected %d bytes, got %d", expected, actual),
		Expected: expected,
		Actual:   actual,
	}
}

// ErrorFromStatus converts a negative decaf448_status_t C ABI return code into a typed Go error.
func ErrorFromStatus(rc int, keyIsPublic bool) error {
	switch rc {
	case StatusOK:
		return nil
	case ErrCodeInvalidScalar:
		return ErrInvalidScalar
	case ErrCodeInvalidElement:
		return ErrInvalidElement
	case ErrCodeInvalidKey:
		if keyIsPublic {
			return ErrInvalidPublicKey
		}
		return ErrInvalidSecretKey
	case ErrCodeInvalidTweak:
		return ErrInvalidTweak
	default:
		return fmt.Errorf("unexpected libdecaf448 status code: %d", rc)
	}
}

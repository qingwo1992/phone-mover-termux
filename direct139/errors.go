package direct139

import "errors"

var (
	ErrNilClient            = errors.New("direct139: nil client")
	ErrMissingAuthorization = errors.New("direct139: authorization is required")
	ErrInvalidAuthorization = errors.New("direct139: authorization is invalid")
	ErrAuthorizationExpired = errors.New("direct139: authorization has expired")
	ErrPollTimeout          = errors.New("direct139: upload polling timed out")
)

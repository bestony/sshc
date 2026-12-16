package secrets

import (
	"fmt"
	"os"
	"runtime"
	"time"
)

// ResolveOptions configures credential backend selection and injectable test doubles.
type ResolveOptions struct {
	Mode        Mode
	GOOS        string
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	Prompter    Prompter
	Keyring     KeyringDriver
	Cache       IdentityCache
	PassRunner  PassRunner
	Now         func() time.Time
}

// Resolve selects and validates the active credential store according to opts.Mode and platform.
func Resolve(opts ResolveOptions) (Store, error) {
	mode := opts.Mode
	if mode == "" {
		mode = ModeAuto
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	userHomeDir := opts.UserHomeDir
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	makeKeyring := func() Store {
		drv := opts.Keyring
		if drv == nil {
			drv = defaultKeyringDriver()
		}
		return newKeyringStore(goos, drv)
	}
	makeFile := func() Store {
		cache := opts.Cache
		if cache == nil {
			cache = defaultIdentityCache()
		}
		return newFileStore(getenv, userHomeDir, opts.Prompter, cache, now)
	}
	makePass := func() Store {
		runner := opts.PassRunner
		if runner == nil {
			runner = execPassRunner{}
		}
		return newPassStore(goos, getenv, userHomeDir, runner)
	}

	switch mode {
	case ModeAuto:
		kr := makeKeyring()
		if err := kr.CheckAvailable(); err == nil {
			return kr, nil
		} else if goos == "darwin" || goos == "windows" {
			return nil, asUnavailableError(err)
		}
		// Headless Linux / Unix without Secret Service falls back to the post-quantum age file store.
		fs := makeFile()
		if err := fs.CheckAvailable(); err != nil {
			return nil, err
		}
		return fs, nil

	case ModeKeyring:
		kr := makeKeyring()
		if err := kr.CheckAvailable(); err != nil {
			return nil, asUnavailableError(err)
		}
		return kr, nil

	case ModeFile:
		fs := makeFile()
		if err := fs.CheckAvailable(); err != nil {
			return nil, err
		}
		return fs, nil

	case ModePass:
		ps := makePass()
		if err := ps.CheckAvailable(); err != nil {
			return nil, asUnavailableError(err)
		}
		return ps, nil

	default:
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("unsupported secret_store %q", mode)}
	}
}

func asUnavailableError(err error) error {
	if err == nil {
		return nil
	}
	var se *Error
	if errorsAs(err, &se) && se.Code == "secret_store_unavailable" {
		return err
	}
	return &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
}

func errorsAs[T error](err error, target *T) bool {
	for err != nil {
		if t, ok := err.(T); ok {
			*target = t
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

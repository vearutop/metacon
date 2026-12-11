// Package metacon is a case manager: it imports logs into per-case SQLite DBs and serves them to people and agents.
package metacon

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

// AdminPassword gets the password of the initial admin, for App.EnsureAdmin: env, a prompt on a terminal, or a generated one.
func AdminPassword() (string, error) {
	if pw := os.Getenv("METACON_ADMIN_PASSWORD"); pw != "" {
		return pw, nil
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		pw := RandomPassword()
		fmt.Fprintf(os.Stderr, "no users yet, created admin with generated password (shown once): %s\n", pw)

		return pw, nil
	}

	ask := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)

		b, err := term.ReadPassword(fd)

		fmt.Fprintln(os.Stderr)

		return string(b), err
	}

	for {
		p1, err := ask(`No users yet. Set the password for "admin": `)
		if err != nil {
			return "", err
		}

		p2, err := ask("Repeat the password: ")
		if err != nil {
			return "", err
		}

		switch {
		case p1 != p2:
			fmt.Fprintln(os.Stderr, "passwords do not match")
		case len(p1) < 8:
			fmt.Fprintln(os.Stderr, "password must have at least 8 characters")
		default:
			return p1, nil
		}
	}
}

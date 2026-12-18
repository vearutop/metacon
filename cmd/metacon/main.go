// Command metacon is the stock metacon server, forks write their own main to register sources and presets.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"

	"github.com/vearutop/metacon"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		cfg   metacon.Config
		root  = flag.String("root", "", "root dir for data")
		httpA = flag.String("http", "", "HTTP listen address or unix socket path")
		httpS = flag.String("https", "", "HTTPS listen address")
		host  = flag.String("https-host", "", "public hostname for automatic Let's Encrypt certificates")
		noTok = flag.Bool("no-init-token", false, "let anyone who opens /finish-setup/ create the admin, no token needed (only for a private network)")
		ver   = flag.Bool("version", false, "print build info and exit")
		admin = flag.Bool("admin", false, "with 'user add': make the user an admin")
	)

	flag.Usage = usage
	flag.Parse()

	if *ver {
		fmt.Print(metacon.Version())

		return nil
	}

	cfg = metacon.Config{Root: *root, HTTP: *httpA, HTTPS: *httpS, HTTPSHost: *host, NoSetupToken: *noTok}

	app, err := metacon.New(cfg)
	if err != nil {
		return err
	}

	if args := flag.Args(); len(args) > 0 {
		if len(args) != 3 || args[0] != "user" || args[1] != "add" {
			flag.Usage()
			os.Exit(2)
		}

		return addUser(app, args[2], *admin)
	}

	return serve(app)
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: metacon [flags] [user add LOGIN]

On the first start (no users) a link to the /finish-setup/ page is printed (with -no-init-token it needs no token and anyone can use it), set the password of "admin" there.
Users are managed on the admin page.
'user add' is a recovery path, its password is read from $METACON_PASSWORD or stdin.`)
	flag.PrintDefaults()
}

func serve(app *metacon.App) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	return app.Run(ctx)
}

// addUser is the recovery path, regular user management is on the admin page.
func addUser(app *metacon.App, login string, admin bool) error {
	pass := os.Getenv("METACON_PASSWORD")
	if pass == "" {
		fmt.Fprint(os.Stderr, "password: ")

		line, _ := bufio.NewReader(os.Stdin).ReadString('\n') //nolint:errcheck // Empty input is rejected below.
		pass = strings.TrimRight(line, "\r\n")
	}

	if pass == "" {
		return errors.New("empty password")
	}

	h, err := metacon.HashPassword(pass)
	if err != nil {
		return err
	}

	if err := app.Store().CreateUser(login, h, admin); err != nil {
		return err
	}

	fmt.Println("user created:", login)

	return nil
}

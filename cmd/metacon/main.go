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
		conf  = flag.String("config", "", "config file (YAML)")
		root  = flag.String("root", "", "root dir for data, overrides config")
		httpA = flag.String("http", "", "HTTP listen address or unix socket path")
		httpS = flag.String("https", "", "HTTPS listen address")
		host  = flag.String("https-host", "", "public hostname for automatic Let's Encrypt certificates")
		ver   = flag.Bool("version", false, "print build info and exit")
		admin = flag.Bool("admin", false, "with 'user add': make the user an admin")
	)

	flag.Usage = usage
	flag.Parse()

	if *ver {
		fmt.Print(metacon.Version())

		return nil
	}

	if *conf != "" {
		var err error
		if cfg, err = metacon.LoadConfig(*conf); err != nil {
			return err
		}
	}

	override(map[*string]string{&cfg.Root: *root, &cfg.HTTP: *httpA, &cfg.HTTPS: *httpS, &cfg.HTTPSHost: *host})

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

// override sets config values from the flags that are given.
func override(flags map[*string]string) {
	for dst, src := range flags {
		if src != "" {
			*dst = src
		}
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: metacon [flags] [user add LOGIN]

On the first start (no users) the password of "admin" is asked on the terminal,
read from $METACON_ADMIN_PASSWORD, or generated. Users are managed on the admin page.
'user add' is a recovery path, its password is read from $METACON_PASSWORD or stdin.`)
	flag.PrintDefaults()
}

func serve(app *metacon.App) error {
	created, err := app.EnsureAdmin(metacon.AdminPassword)
	if err != nil {
		return err
	}

	if created {
		fmt.Fprintln(os.Stderr, `created user "admin", log in and add other users on the admin page`)
	}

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

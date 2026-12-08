//go:build !androidtun || !linux

package main

import "errors"

func startTunFromSocket(socketName, socksAddr string, mtu int) (func(), error) {
	return nil, errors.New("TUN mode requires linux binary built with -tags androidtun")
}

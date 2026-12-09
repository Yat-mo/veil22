//go:build androidtun && linux

package main

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/engine"
	"github.com/xjasonlyu/tun2socks/v2/log"
)

// startTunFromSocket connects to the Android VpnService's abstract Unix domain socket
// (e.g. "@veil22_tun_12345"), receives the TUN file descriptor via SCM_RIGHTS, sends a
// 1-byte ACK, and starts tun2socks's high-BDP gVisor TCP/IP + UDP stack pointing at socksAddr.
func startTunFromSocket(socketName, socksAddr string, mtu int) (func(), error) {
	if mtu <= 0 {
		mtu = 1500
	}
	// tun2socks parses the level with zapcore.ParseLevel ("debug"|"info"|"warn"|"error"|...);
	// engine.Start() calls log.Fatalf on a bad key and would kill the whole app,
	// so validate up front and return an error instead.
	const logLevel = "warn"
	if _, err := log.ParseLevel(logLevel); err != nil {
		return nil, fmt.Errorf("tun2socks log level %q: %w", logLevel, err)
	}
	var uc *net.UnixConn
	var err error
	addr := &net.UnixAddr{Name: socketName, Net: "unix"}
	for attempt := 0; attempt < 25; attempt++ {
		uc, err = net.DialUnix("unix", nil, addr)
		if err == nil {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("dial tun socket %s: %w", socketName, err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, flags, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("recv tun fd: %w", err)
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return nil, fmt.Errorf("control message truncated on %s", socketName)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse cmsg: %w", err)
	}
	tunFD := -1
	for i := range msgs {
		fds, ferr := syscall.ParseUnixRights(&msgs[i])
		if ferr == nil {
			for _, fd := range fds {
				if tunFD < 0 {
					tunFD = fd
				} else {
					_ = syscall.Close(fd)
				}
			}
		}
	}
	if tunFD < 0 {
		return nil, fmt.Errorf("no file descriptor delivered on %s", socketName)
	}
	_, _ = uc.Write([]byte{'K'})

	engine.Insert(&engine.Key{
		MTU:                      mtu,
		Proxy:                    "socks5://" + socksAddr,
		Device:                   fmt.Sprintf("fd://%d", tunFD),
		LogLevel:                 logLevel,
		TCPModerateReceiveBuffer: true,
		TCPSendBufferSize:        "4MB",
		TCPReceiveBufferSize:     "4MB",
		UDPTimeout:               60 * time.Second,
	})
	engine.Start()

	return func() {
		engine.Stop()
	}, nil
}

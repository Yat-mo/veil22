package mux

import (
	"encoding/binary"
	"errors"
	"slices"
)

const (
	FrameHeaderLen = 7 // cmd(1) + streamID(4) + length(2)

	CmdPad    byte = 0x00 // dummy padding bytes, silently discarded
	CmdSYN    byte = 0x01 // open stream: proto(1) || SOCKS5_ADDR || optional early payload
	CmdSYNACK byte = 0x02 // confirm open: empty=OK, non-empty=UTF-8 error
	CmdPSH    byte = 0x03 // stream data (TCP bytes, or UDP SOCKS5_ADDR || datagram)
	CmdFIN    byte = 0x04 // graceful write-half close
	CmdRST    byte = 0x05 // immediate abort
	CmdWindow byte = 0x06 // credit-based flow-control delta (u32be)
	CmdPing   byte = 0x07 // keepalive request (opaque token)
	CmdPong   byte = 0x08 // keepalive response (echo token)
	CmdRekey  byte = 0x09 // one-way symmetric ratchet trigger (last frame in record)
	CmdConfig byte = 0x0A // server -> client dynamic paddingScheme update
	CmdClose  byte = 0x0B // graceful session teardown

	ProtoTCP byte = 0x01
	ProtoUDP byte = 0x02

	MaxFramePayload = 16000
)

var (
	ErrSessionClosed = errors.New("mux session closed")
	ErrStreamClosed  = errors.New("mux stream closed")
	ErrStreamReset   = errors.New("mux stream reset")
	ErrMaxStreams    = errors.New("mux session reached max concurrent streams")
	ErrBadFrame      = errors.New("malformed mux frame")
	ErrSYNTimeout    = errors.New("timed out waiting for SYNACK")
)

// RemoteOpenError represents an application-level CmdSYNACK dial failure
// returned by the remote server over a healthy multiplexed session.
type RemoteOpenError struct {
	Reason string
}

func (e *RemoteOpenError) Error() string {
	return "remote open failed: " + e.Reason
}

func appendFrame(dst []byte, cmd byte, sid uint32, data []byte) []byte {
	need := FrameHeaderLen + len(data)
	dst = slices.Grow(dst, need)
	off := len(dst)
	dst = dst[:off+need]
	dst[off] = cmd
	binary.BigEndian.PutUint32(dst[off+1:off+5], sid)
	binary.BigEndian.PutUint16(dst[off+5:off+7], uint16(len(data)))
	copy(dst[off+FrameHeaderLen:], data)
	return dst
}

func encodeFrame(cmd byte, sid uint32, data []byte) []byte {
	return appendFrame(make([]byte, 0, FrameHeaderLen+len(data)), cmd, sid, data)
}

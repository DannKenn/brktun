package netpath

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"time"
)

// DefaultLocalNTPAddr is the loopback UDP port where the controller answers
// redirected SNTP queries from warp-svc so startup clock chatter settles
// without touching the network or requiring CAP_SYS_TIME.
const DefaultLocalNTPAddr = "127.0.0.1:1123"

const (
	sntpPacketLen   = 48
	ntpEpochOffset  = uint64(2208988800)
	ntpFracScale    = uint64(1) << 32
	nanosPerSecond  = uint64(1_000_000_000)
	sntpModeClient  = 3
	sntpModeSymAct  = 1
	sntpModeServer  = 4
	sntpStratum     = 2
	sntpPrecision   = 0xec
	sntpDispersion  = 0x00000100
	sntpDefaultVers = 4
)

type LocalNTPResponder struct {
	conn net.PacketConn
	addr string
	wg   sync.WaitGroup
}

func StartLocalNTP(ctx context.Context, addr string) (*LocalNTPResponder, error) {
	if addr == "" {
		return nil, errors.New("empty local SNTP listen address")
	}
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen local SNTP %s: %w", addr, err)
	}
	r := &LocalNTPResponder{
		conn: conn,
		addr: conn.LocalAddr().String(),
	}
	r.wg.Add(1)
	go r.serve()
	return r, nil
}

func (r *LocalNTPResponder) serve() {
	defer r.wg.Done()
	buf := make([]byte, 512)
	for {
		n, peer, err := r.conn.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		resp, ok := buildSNTPResponse(buf[:n], time.Now())
		if !ok {
			continue
		}
		if _, writeErr := r.conn.WriteTo(resp, peer); errors.Is(writeErr, net.ErrClosed) {
			return
		}
	}
}

func (r *LocalNTPResponder) Stop(_ context.Context) error {
	if r == nil {
		return nil
	}
	err := r.conn.Close()
	r.wg.Wait()
	if err != nil {
		return fmt.Errorf("close local NTP responder: %w", err)
	}
	return nil
}

func buildSNTPResponse(req []byte, now time.Time) ([]byte, bool) {
	if len(req) < sntpPacketLen {
		return nil, false
	}
	mode := req[0] & 0x07
	if mode != sntpModeClient && mode != sntpModeSymAct {
		return nil, false
	}
	vn := (req[0] >> 3) & 0x07
	if vn == 0 {
		vn = sntpDefaultVers
	}
	resp := make([]byte, sntpPacketLen)
	resp[0] = (vn << 3) | sntpModeServer
	resp[1] = sntpStratum
	resp[2] = req[2]
	resp[3] = sntpPrecision
	binary.BigEndian.PutUint32(resp[8:12], sntpDispersion)
	copy(resp[12:16], "LOCL")
	writeNTPTimestamp(resp[16:24], now)
	copy(resp[24:32], req[40:48])
	writeNTPTimestamp(resp[32:40], now)
	writeNTPTimestamp(resp[40:48], now)
	return resp, true
}

func writeNTPTimestamp(dst []byte, now time.Time) {
	ntpSec := min(uint64(max(now.Unix(), 0))+ntpEpochOffset, math.MaxUint32)
	nsec := max(now.Nanosecond(), 0)
	frac := min(uint64(nsec)*ntpFracScale/nanosPerSecond, math.MaxUint32)
	binary.BigEndian.PutUint32(dst[0:4], uint32(ntpSec))
	binary.BigEndian.PutUint32(dst[4:8], uint32(frac))
}

//go:build linux

package killsessions

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// Netlink constants not exported by package syscall
// (linux/sock_diag.h, linux/inet_diag.h).
const (
	netlinkSockDiag  = 4  // NETLINK_SOCK_DIAG
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY
	sockDestroy      = 21 // SOCK_DESTROY

	nlmsgHdrLen    = 16
	diagReqLen     = 56 // struct inet_diag_req_v2
	diagSockIDLen  = 48 // struct inet_diag_sockid
	diagMsgMinLen  = 72 // struct inet_diag_msg
	recvBufferSize = 64 << 10

	// TCP states (include/net/tcp_states.h).
	tcpTimeWait = 6
	tcpClose    = 7
	tcpListen   = 10
	tcpMaxState = 12
)

// liveStates selects every TCP state except LISTEN, TIME_WAIT and CLOSE.
const liveStates = (uint32(1)<<(tcpMaxState+1) - 2) &^ (1<<tcpTimeWait | 1<<tcpClose | 1<<tcpListen)

type netlinkTransport struct {
	fd  int
	seq uint32
	buf []byte
}

func openTransport() (transport, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return nil, fmt.Errorf("killsessions: netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("killsessions: netlink bind: %w", err)
	}
	return &netlinkTransport{fd: fd, buf: make([]byte, recvBufferSize)}, nil
}

func (n *netlinkTransport) close() { _ = syscall.Close(n.fd) }

// request encodes nlmsghdr + inet_diag_req_v2.
func request(typ, flags uint16, seq uint32, states uint32, id sockID) []byte {
	b := make([]byte, nlmsgHdrLen+diagReqLen)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], nlmsgHdrLen+diagReqLen)
	ne.PutUint16(b[4:], typ)
	ne.PutUint16(b[6:], flags)
	ne.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0] = id.family
	r[1] = syscall.IPPROTO_TCP
	ne.PutUint32(r[4:], states)
	encodeSockID(r[8:8+diagSockIDLen], id)
	return b
}

func encodeSockID(b []byte, id sockID) {
	ne := binary.NativeEndian
	binary.BigEndian.PutUint16(b[0:], id.sport)
	binary.BigEndian.PutUint16(b[2:], id.dport)
	copy(b[4:20], id.src[:])
	copy(b[20:36], id.dst[:])
	ne.PutUint32(b[36:], id.ifidx)
	ne.PutUint32(b[40:], id.cookie[0])
	ne.PutUint32(b[44:], id.cookie[1])
}

func decodeSockID(family uint8, b []byte) sockID {
	ne := binary.NativeEndian
	id := sockID{family: family}
	id.sport = binary.BigEndian.Uint16(b[0:])
	id.dport = binary.BigEndian.Uint16(b[2:])
	copy(id.src[:], b[4:20])
	copy(id.dst[:], b[20:36])
	id.ifidx = ne.Uint32(b[36:])
	id.cookie[0] = ne.Uint32(b[40:])
	id.cookie[1] = ne.Uint32(b[44:])
	return id
}

func (n *netlinkTransport) send(msg []byte) error {
	return syscall.Sendto(n.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// receive reads netlink messages for seq and calls fn for each payload
// of type typ until NLMSG_DONE (dump) or an NLMSG_ERROR ack.
func (n *netlinkTransport) receive(seq uint32, fn func(typ uint16, payload []byte)) error {
	ne := binary.NativeEndian
	for {
		k, _, err := syscall.Recvfrom(n.fd, n.buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		b := n.buf[:k]
		for len(b) >= nlmsgHdrLen {
			l := int(ne.Uint32(b[0:]))
			if l < nlmsgHdrLen || l > len(b) {
				return errors.New("malformed netlink message")
			}
			typ := ne.Uint16(b[4:])
			mseq := ne.Uint32(b[8:])
			payload := b[nlmsgHdrLen:l]
			b = b[min(nlmsgAlign(l), len(b)):]
			if mseq != seq {
				continue
			}
			switch typ {
			case syscall.NLMSG_DONE:
				return nil
			case syscall.NLMSG_ERROR:
				if len(payload) < 4 {
					return errors.New("short netlink error message")
				}
				var code int32 // negative errno, or 0 for an ack
				if _, err := binary.Decode(payload[:4], ne, &code); err != nil {
					return err
				}
				if code < 0 {
					return syscall.Errno(uint16(-code)) //nolint:gosec // errno values fit in 12 bits
				}
				return nil // ack
			default:
				fn(typ, payload)
			}
		}
	}
}

func nlmsgAlign(l int) int { return (l + 3) &^ 3 }

func (n *netlinkTransport) dump(family uint8) ([]sockID, error) {
	n.seq++
	msg := request(sockDiagByFamily, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, n.seq, liveStates, sockID{family: family})
	if err := n.send(msg); err != nil {
		return nil, err
	}
	var ids []sockID
	err := n.receive(n.seq, func(typ uint16, p []byte) {
		if typ != sockDiagByFamily || len(p) < diagMsgMinLen {
			return
		}
		// inet_diag_msg: family, state, timer, retrans, then the sockid.
		ids = append(ids, decodeSockID(p[0], p[4:4+diagSockIDLen]))
	})
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil // family not available (e.g. IPv6 disabled)
	}
	return ids, err
}

func (n *netlinkTransport) destroy(id sockID) error {
	n.seq++
	msg := request(sockDestroy, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, n.seq, liveStates, id)
	if err := n.send(msg); err != nil {
		return err
	}
	err := n.receive(n.seq, func(uint16, []byte) {})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ENOENT):
		return errNoSocket
	case errors.Is(err, syscall.EOPNOTSUPP):
		return errNotSupported
	default:
		return err
	}
}

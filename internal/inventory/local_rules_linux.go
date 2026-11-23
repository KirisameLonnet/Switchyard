package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"time"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var (
	ErrLocalRulesUnknown    = errors.New("local rule observation unavailable or invalid")
	ErrLocalRulesPermission = errors.New("local rule observation permission denied")
)

// LocalRules is a non-atomic, untrusted kernel observation. Even a completed
// dump does not establish freshness, authenticity, authorization, ownership,
// namespace scope, or completeness; Complete is always false. Rules retain
// kernel message order and duplicate priorities. Unsupported entries must not
// be treated as fully understood routing semantics.
type LocalRules struct {
	Rules    []LinuxRuleObservation
	Complete bool
}

// ObserveLocalRules sends only a read-only RTM_GETRULE dump. The netlink
// socket is created in the executing OS thread's current network namespace,
// which may be the host's. Callers must authorize and verify the intended
// namespace; setns callers must lock the OS thread. This function does not
// establish a tenant, namespace identity, freshness, ownership or authority.
// No rule contents are logged. Partial, truncated, interrupted or malformed
// responses and cancellation return no observations. Limits apply to total
// bytes and messages as well as each datagram and elapsed time.
// Deadline/cancellation checks happen between synchronous system calls and
// parsing steps; they cannot forcibly preempt a blocked call or CPU work.
func ObserveLocalRules(ctx context.Context) (LocalRules, error) {
	if ctx == nil {
		return LocalRules{}, ErrLocalRulesUnknown
	}
	if err := ctx.Err(); err != nil {
		return LocalRules{}, err
	}
	deadline := time.Now().Add(routeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return LocalRules{}, localRuleErr(err)
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalRules{}, localRuleErr(err)
	}
	address, err := unix.Getsockname(fd)
	if err != nil {
		return LocalRules{}, localRuleErr(err)
	}
	local, ok := address.(*unix.SockaddrNetlink)
	if !ok || local == nil || local.Pid == 0 {
		return LocalRules{}, ErrLocalRulesUnknown
	}
	payload, err := (&rtnetlink.RuleMessage{Family: unix.AF_UNSPEC}).MarshalBinary()
	if err != nil {
		return LocalRules{}, ErrLocalRulesUnknown
	}
	req := netlink.Message{Header: netlink.Header{Length: uint32(unix.NLMSG_HDRLEN + len(payload)), Type: netlink.HeaderType(unix.RTM_GETRULE), Flags: netlink.Request | netlink.Dump, Sequence: 1, PID: local.Pid}, Data: payload}
	encoded, err := req.MarshalBinary()
	if err != nil {
		return LocalRules{}, ErrLocalRulesUnknown
	}
	if err = unix.Sendto(fd, encoded, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalRules{}, localRuleErr(err)
	}
	state := localRuleDump{sequence: req.Header.Sequence, pid: local.Pid}
	buf := make([]byte, maxRouteDatagram)
	for {
		if err = localRuleDeadline(ctx, deadline, time.Now()); err != nil {
			return LocalRules{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if err = ctx.Err(); err != nil {
				return LocalRules{}, err
			}
			return LocalRules{}, ErrLocalRulesUnknown
		}
		wait := 100 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err = unix.Poll(poll, int((wait+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalRules{}, localRuleErr(err)
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return LocalRules{}, ErrLocalRulesUnknown
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, flags, sender, err := unix.Recvmsg(fd, buf, nil, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalRules{}, localRuleErr(err)
		}
		if err = localRuleDeadline(ctx, deadline, time.Now()); err != nil {
			return LocalRules{}, err
		}
		done, err := consumeLocalRuleDatagram(&state, buf[:n], flags, sender)
		if err != nil {
			return LocalRules{}, err
		}
		if err = localRuleDeadline(ctx, deadline, time.Now()); err != nil {
			return LocalRules{}, err
		}
		if done {
			return finishLocalRules(ctx, state.bodies, deadline, time.Now)
		}
	}
}

func localRuleDeadline(ctx context.Context, deadline, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !now.Before(deadline) {
		return ErrLocalRulesUnknown
	}
	return nil
}

func finishLocalRules(ctx context.Context, bodies [][]byte, deadline time.Time, now func() time.Time) (LocalRules, error) {
	if err := localRuleDeadline(ctx, deadline, now()); err != nil {
		return LocalRules{}, err
	}
	rules, err := DecodeLinuxRuleMessages(LinuxRuleByteOrder(hostLinuxLinkByteOrder()), bodies)
	if err != nil {
		return LocalRules{}, ErrLocalRulesUnknown
	}
	if err = localRuleDeadline(ctx, deadline, now()); err != nil {
		return LocalRules{}, err
	}
	return LocalRules{Rules: rules, Complete: false}, nil
}

func localRuleErr(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return ErrLocalRulesPermission
	}
	return ErrLocalRulesUnknown
}

type localRuleDump struct {
	sequence, pid uint32
	count, total  int
	bodies        [][]byte
	done          bool
}

func consumeLocalRuleDatagram(state *localRuleDump, data []byte, flags int, source unix.Sockaddr) (bool, error) {
	sender, ok := source.(*unix.SockaddrNetlink)
	if state == nil || !ok || sender == nil || sender.Family != unix.AF_NETLINK || sender.Pid != 0 || sender.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(data) == 0 {
		return false, ErrLocalRulesUnknown
	}
	return state.addDatagram(data)
}
func (d *localRuleDump) addDatagram(data []byte) (bool, error) {
	if d.done || len(data) > maxRouteDatagram || len(data) > maxLinuxRuleSnapshotBytes-d.total {
		return false, ErrLocalRulesUnknown
	}
	d.total += len(data)
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(messages) == 0 {
		return false, ErrLocalRulesUnknown
	}
	consumed := 0
	for _, m := range messages {
		consumed += (int(m.Header.Len) + 3) &^ 3
		d.count++
		// Limit includes the terminal message, preserving space for it after
		// exactly maxLinuxRuleMessages rules.
		if d.count > maxLinuxRuleMessages+1 || m.Header.Seq != d.sequence || m.Header.Pid != d.pid || d.done || m.Header.Flags & ^uint16(unix.NLM_F_MULTI) != 0 {
			return false, ErrLocalRulesUnknown
		}
		switch m.Header.Type {
		case unix.NLMSG_DONE:
			if m.Header.Flags&unix.NLM_F_MULTI == 0 || (len(m.Data) != 0 && len(m.Data) != 4) {
				return false, ErrLocalRulesUnknown
			}
			if len(m.Data) == 4 && binary.NativeEndian.Uint32(m.Data) != 0 {
				code := int32(binary.NativeEndian.Uint32(m.Data))
				if code < 0 {
					return false, localRuleErr(syscall.Errno(-code))
				}
				return false, ErrLocalRulesUnknown
			}
			d.done = true
		case unix.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				code := int32(binary.NativeEndian.Uint32(m.Data))
				if code < 0 {
					return false, localRuleErr(syscall.Errno(-code))
				}
			}
			return false, ErrLocalRulesUnknown
		case unix.RTM_NEWRULE:
			if m.Header.Flags&unix.NLM_F_MULTI == 0 || len(d.bodies) >= maxLinuxRuleMessages || len(m.Data) < linuxRuleHeaderBytes || len(m.Data) > maxLinuxRuleMessageBytes {
				return false, ErrLocalRulesUnknown
			}
			d.bodies = append(d.bodies, append([]byte(nil), m.Data...))
		default:
			return false, ErrLocalRulesUnknown
		}
	}
	if consumed != len(data) {
		return false, ErrLocalRulesUnknown
	}
	return d.done, nil
}

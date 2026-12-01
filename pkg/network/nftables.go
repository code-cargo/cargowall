//   Copyright 2026 BoxBuild Inc DBA CodeCargo
//
//   Licensed under the Apache License, Version 2.0 (the "License");
//   you may not use this file except in compliance with the License.
//   You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
//   Unless required by applicable law or agreed to in writing, software
//   distributed under the License is distributed on an "AS IS" BASIS,
//   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//   See the License for the specific language governing permissions and
//   limitations under the License.

//go:build linux

package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The nf_tables encoding of cargowall's tables, the redirect's and the
// container DNS addresses' guards: the expression helpers their rules are
// written in (dns_redirect.go and ownedguard.go hold the rules themselves),
// and their messages, framed here on a socket the table's owner keeps.
// google/nftables encodes the rule expressions, but its released Conn
// cannot carry these tables: it writes every table with no flags, and it
// hides the socket, while an owned table must be created, changed and
// deleted from the one socket that owns it.

// nftTableFOwner is NFT_TABLE_F_OWNER (include/uapi/linux/netfilter/
// nf_tables.h, kernel 5.12; x/sys/unix does not carry it). An owned table
// can be changed or deleted only from the netlink socket that created it,
// and the kernel deletes it when that socket closes. An older kernel
// refuses the flag.
const nftTableFOwner = 0x2

// nftTimeout bounds each transaction's wait for the kernel's answers, so a
// lost reply cannot stall startup or shutdown.
const nftTimeout = 2 * time.Second

// tableFamily is a table's nf_tables family. The redirect's is inet when it
// covers IPv6 as well as IPv4, ip when it covers IPv4 alone (see
// RedirectSpec); a guard's is its address's, ip or ip6, or arp for the
// IPv4 address's neighbour answers.
type tableFamily byte

const (
	familyIP   tableFamily = unix.NFPROTO_IPV4
	familyIP6  tableFamily = unix.NFPROTO_IPV6
	familyInet tableFamily = unix.NFPROTO_INET
	familyARP  tableFamily = unix.NFPROTO_ARP
)

// nfARPIn is NF_ARP_IN (include/uapi/linux/netfilter_arp.h), the arp
// family's input hook, which x/sys/unix does not carry.
const nfARPIn = 0

// metaKeyIIFKIND is NFT_META_IIFKIND (include/uapi/linux/netfilter/
// nf_tables.h, kernel 5.1): the rtnetlink kind of the interface a packet
// arrived on, such as "bridge" or "veth". Neither x/sys/unix nor
// google/nftables carries it.
const metaKeyIIFKIND expr.MetaKey = 26

// String is the family as nft spells it, for messages that name the table.
func (f tableFamily) String() string {
	switch f {
	case familyInet:
		return "inet"
	case familyIP6:
		return "ip6"
	case familyARP:
		return "arp"
	}
	return "ip"
}

// other is the redirect's family it is not, whose leftover install removes.
func (f tableFamily) other() tableFamily {
	if f == familyInet {
		return familyIP
	}
	return familyInet
}

// Expression helpers. A match loads into register 1 and compares it; dnat
// loads its address into register 1 and its port into register 2.

// nfproto matches the packet's family, which an inet table's rules must
// before reading an address: the header layouts differ.
func nfproto(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

// udpAndTCP is rule twice, given the UDP match and then the TCP one: DNS
// rides both.
func udpAndTCP(rule func(proto []expr.Any) []expr.Any) [][]expr.Any {
	return [][]expr.Any{rule(l4proto(unix.IPPROTO_UDP)), rule(l4proto(unix.IPPROTO_TCP))}
}

func l4proto(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

// Offsets of the source and destination ports, which TCP and UDP place
// alike at the head of their headers.
const (
	srcPort = 0
	dstPort = 2
)

func port(offset uint32, p uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(p)},
	}
}

// daddr compares the leading len(addr) bytes of the IPv4 destination, which
// sits 16 bytes into the header, so a byte-aligned prefix is its own bytes.
func daddr(op expr.CmpOp, addr []byte) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: uint32(len(addr))},
		&expr.Cmp{Op: op, Register: 1, Data: addr},
	}
}

// daddr6 compares the whole IPv6 destination, 24 bytes into the header.
func daddr6(op expr.CmpOp, addr net.IP) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: net.IPv6len},
		&expr.Cmp{Op: op, Register: 1, Data: addr.To16()},
	}
}

func markIs(mark uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
	}
}

// iifname compares the whole interface name, NUL padding included, so
// "lo" does not also match "lo0".
func iifname(op expr.CmpOp, name string) []expr.Any {
	padded := make([]byte, unix.IFNAMSIZ)
	copy(padded, name)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: op, Register: 1, Data: padded},
	}
}

// iifkind compares the kind of the interface a packet arrived on, NUL
// padded as the kernel loads it. An interface without a kind, such as a
// physical NIC, matches no kind: the expression breaks off the rule.
func iifkind(op expr.CmpOp, kind string) []expr.Any {
	padded := make([]byte, unix.IFNAMSIZ)
	copy(padded, kind)
	return []expr.Any{
		&expr.Meta{Key: metaKeyIIFKIND, Register: 1},
		&expr.Cmp{Op: op, Register: 1, Data: padded},
	}
}

// iifnamePrefix compares only the prefix's bytes: nft's "br-*", iptables'
// "br-+".
func iifnamePrefix(op expr.CmpOp, prefix string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: op, Register: 1, Data: []byte(prefix)},
	}
}

func ctStateNew() []expr.Any { return ctState(expr.CtStateBitNEW, expr.CmpOpNeq) }

// ctState matches a packet by one bit of its conntrack state: set for
// CmpOpNeq, clear for CmpOpEq.
func ctState(bit uint32, op expr.CmpOp) []expr.Any {
	zero := binaryutil.NativeEndian.PutUint32(0)
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(bit), Xor: zero,
		},
		&expr.Cmp{Op: op, Register: 1, Data: zero},
	}
}

// dnat rewrites the destination to addr:p, in addr's family: an IPv4
// address, however it is held, is written as its 4 bytes.
func dnat(addr net.IP, p uint16) []expr.Any {
	family := uint32(unix.NFPROTO_IPV6)
	if ip4 := addr.To4(); ip4 != nil {
		family, addr = unix.NFPROTO_IPV4, ip4
	}
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: addr},
		&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(p)},
		&expr.NAT{
			Type: expr.NATTypeDestNAT, Family: family,
			RegAddrMin: 1, RegProtoMin: 2, Specified: true,
		},
	}
}

func verdict(kind expr.VerdictKind) []expr.Any {
	return []expr.Any{&expr.Verdict{Kind: kind}}
}

// ctTracked matches a packet nothing has left untracked: one a notrack
// ahead of this rule exempted from conntrack fails it. Ahead of conntrack a
// packet has no entry yet, which is not the same state.
func ctTracked() []expr.Any { return ctState(expr.CtStateBitUNTRACKED, expr.CmpOpEq) }

// ctOriginalZone puts the flow a packet starts in conntrack zone zone, in
// its original direction alone (nft's "ct original zone set"): the packet
// matches only entries made in that zone, and the entry it makes is found
// by no packet outside it, while the flow's replies, which carry no zone,
// still find that entry by its reply tuple. It takes effect only in a chain
// that runs ahead of conntrack, and there it tracks even a packet a notrack
// had exempted, so a rule that must leave those alone matches ctTracked
// first. On a packet an earlier chain has already given a zone it does
// nothing: that zone stands. key is NFT_CT_ZONE; a test passes one the
// kernel refuses, to stand in for a kernel built without conntrack zones.
func ctOriginalZone(key expr.CtKey, zone uint16) []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint16(zone)},
		ctZoneSet{key: key, sreg: 1},
	}
}

// ipCtDirOriginal is IP_CT_DIR_ORIGINAL (include/uapi/linux/netfilter/
// nf_conntrack_tuple_common.h).
const ipCtDirOriginal = 0

// ctZoneSet is the ct statement that sets a flow's zone in one direction.
// google/nftables cannot encode it: for a ct statement that sets a key it
// writes no direction, and where it writes one, for a key it reads, it
// writes four bytes where the kernel reads one. A zone set without its
// direction would hold both directions of the flow, and the flow's replies,
// which arrive in no zone, would never find it. So marshalExpr encodes this
// one, from its own fields. It embeds the library's expression only to be
// one in a rule's list, expr.Any's methods being unexported, and embeds it
// nil: handed to the library's encoder by mistake, a statement that carried
// its fields there would be written without its direction, a valid rule
// that hides every flow from its replies, and nothing would say so. Nil, it
// panics there instead.
type ctZoneSet struct {
	*expr.Ct            // always nil
	key      expr.CtKey // NFT_CT_ZONE
	sreg     uint32     // the register that holds the zone
}

// marshalExpr is e as one element of a rule's expression list: the
// library's encoding of every expression but a ctZoneSet, which is encoded
// here with its direction.
func marshalExpr(fam tableFamily, e expr.Any) ([]byte, error) {
	set, ok := e.(ctZoneSet)
	if !ok {
		return expr.Marshal(byte(fam), e)
	}
	data := netlink.NewAttributeEncoder()
	data.ByteOrder = binary.BigEndian
	data.Uint32(unix.NFTA_CT_KEY, uint32(set.key))
	data.Uint32(unix.NFTA_CT_SREG, set.sreg)
	data.Uint8(unix.NFTA_CT_DIRECTION, ipCtDirOriginal)
	b, err := data.Encode()
	if err != nil {
		return nil, err
	}
	return netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_EXPR_NAME, Data: []byte("ct\x00")},
		{Type: unix.NLA_F_NESTED | unix.NFTA_EXPR_DATA, Data: b},
	})
}

// redirectChain is one base chain of a table, the redirect's or a guard's,
// and its rules, in order.
type redirectChain struct {
	name     string
	kind     string // nft chain type: "nat" or "filter"
	hook     uint32 // NF_INET_*
	priority int32
	rules    [][]expr.Any
}

// nftMsg is one nf_tables request on a table of family fam. Every request
// asks for an ack, which is how transact learns each one's fate.
func nftMsg(fam tableFamily, msgType uint16, flags netlink.HeaderFlags, attrs func(ae *netlink.AttributeEncoder)) (netlink.Message, error) {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian // nf_tables attributes are network order
	attrs(ae)
	data, err := ae.Encode()
	if err != nil {
		return netlink.Message{}, err
	}
	return netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | msgType),
			Flags: netlink.Request | netlink.Acknowledge | flags,
		},
		Data: append(nfgenmsg(byte(fam)), data...),
	}, nil
}

func newTableMsg(fam tableFamily, table string, flags uint32) (netlink.Message, error) {
	return nftMsg(fam, unix.NFT_MSG_NEWTABLE, netlink.Create, func(ae *netlink.AttributeEncoder) {
		ae.String(unix.NFTA_TABLE_NAME, table)
		ae.Uint32(unix.NFTA_TABLE_FLAGS, flags)
	})
}

func delTableMsg(fam tableFamily, table string) (netlink.Message, error) {
	return nftMsg(fam, unix.NFT_MSG_DELTABLE, 0, func(ae *netlink.AttributeEncoder) {
		ae.String(unix.NFTA_TABLE_NAME, table)
	})
}

// chainMsgs is the chain in table followed by its rules, appended in order.
func chainMsgs(fam tableFamily, table string, c redirectChain) ([]netlink.Message, error) {
	chain, err := nftMsg(fam, unix.NFT_MSG_NEWCHAIN, netlink.Create, func(ae *netlink.AttributeEncoder) {
		ae.String(unix.NFTA_CHAIN_TABLE, table)
		ae.String(unix.NFTA_CHAIN_NAME, c.name)
		ae.Nested(unix.NFTA_CHAIN_HOOK, func(hook *netlink.AttributeEncoder) error {
			hook.Uint32(unix.NFTA_HOOK_HOOKNUM, c.hook)
			hook.Uint32(unix.NFTA_HOOK_PRIORITY, uint32(c.priority))
			return nil
		})
		ae.String(unix.NFTA_CHAIN_TYPE, c.kind)
	})
	if err != nil {
		return nil, fmt.Errorf("chain %s: %w", c.name, err)
	}
	msgs := []netlink.Message{chain}
	for i, exprs := range c.rules {
		rule, err := nftMsg(fam, unix.NFT_MSG_NEWRULE, netlink.Create|netlink.Append, func(ae *netlink.AttributeEncoder) {
			ae.String(unix.NFTA_RULE_TABLE, table)
			ae.String(unix.NFTA_RULE_CHAIN, c.name)
			ae.Nested(unix.NFTA_RULE_EXPRESSIONS, func(list *netlink.AttributeEncoder) error {
				for _, e := range exprs {
					b, err := marshalExpr(fam, e)
					if err != nil {
						return err
					}
					list.Bytes(netlink.Nested|unix.NFTA_LIST_ELEM, b)
				}
				return nil
			})
		})
		if err != nil {
			return nil, fmt.Errorf("chain %s rule %d: %w", c.name, i, err)
		}
		msgs = append(msgs, rule)
	}
	return msgs, nil
}

// transact sends msgs as one nf_tables transaction, which the kernel
// applies whole or not at all, and waits for its answer to each. The first
// error ends the wait: a transaction refused as a whole, for want of
// CAP_NET_ADMIN or of nf_tables, is answered with one error and no acks.
// The caller closes the socket after an error, dropping whatever answers
// are still queued.
//
// The kernel runs the whole transaction inside the send, module loads for
// the nat chain type and expressions included, which on a cold host can
// take seconds; by the time the send returns, every answer is queued. So
// the deadline bounds only the wait for them, set once the send is done: a
// deadline running from before it could expire during a transaction that
// committed and refuse to read its answers.
func transact(conn *netlink.Conn, msgs []netlink.Message) error {
	// The batch markers carry the subsystem the transaction is for in
	// nfgenmsg's resource id.
	marker := func(t netlink.HeaderType) netlink.Message {
		return netlink.Message{
			Header: netlink.Header{Type: t, Flags: netlink.Request},
			Data:   []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES},
		}
	}
	batch := make([]netlink.Message, 0, len(msgs)+2)
	batch = append(batch, marker(unix.NFNL_MSG_BATCH_BEGIN))
	batch = append(batch, msgs...)
	batch = append(batch, marker(unix.NFNL_MSG_BATCH_END))
	if _, err := conn.SendMessages(batch); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Now().Add(nftTimeout)); err != nil {
		return err
	}
	for acked := 0; acked < len(msgs); {
		replies, err := conn.Receive()
		if err != nil {
			return err
		}
		acked += len(replies)
	}
	return nil
}

// nftDrain is how long transactKeep waits for one more answer before it
// takes a refused transaction's answers for read.
const nftDrain = 50 * time.Millisecond

// transactKeep is transact on a socket that is kept after a refusal. A
// refused transaction is answered once for each of its requests, and
// transact stops at the first error: the rest stay queued, and the next
// transaction on the socket would read them as its own. This reads them
// off. Every answer is queued by the time the send returns (see transact),
// so a short wait for one more finds the queue empty.
func transactKeep(conn *netlink.Conn, msgs []netlink.Message) error {
	err := transact(conn, msgs)
	if err == nil {
		return nil
	}
	for range msgs {
		if conn.SetReadDeadline(time.Now().Add(nftDrain)) != nil {
			break
		}
		if _, rerr := conn.Receive(); errors.Is(rerr, os.ErrDeadlineExceeded) {
			break
		}
	}
	return err
}

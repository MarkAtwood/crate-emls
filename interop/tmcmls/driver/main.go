// Command driver is a line-oriented driver for tmc/mls, so that Rust tests
// can use it as an interoperability oracle. It speaks the same protocol as
// the bcmls, ts-mls and MLSpp drivers.
//
// Each request is one line: a command and its arguments, binary values in
// hex ("-" for none). Each reply is one line: "ok" and words, or "err" and
// a message. Clients are named; each holds a signature key pair, its latest
// KeyPackage with its private keys, its group state, the next state of a
// commit it sent until that commit is merged, and its external PSKs.
//
// Beyond the commands the other drivers share, a few build what tmc/mls
// should refuse, for the tests that check its refusals: "create" and
// "keypackage" take extensions, "commit-gce" commits group context
// extensions, "forged-keypackage" signs with a small-order Ed25519 key, and
// "update ... badsig" spoils the new leaf's signature.
//
// The driver itself reads no clock and draws no randomness beyond asking
// tmc/mls for keys. tmc/mls reads the system clock when it commits, to
// check the lifetimes of the KeyPackages it adds and of the leaves it
// stages (Group.staged and Group.commit in create.go); every leaf here and
// in the tests is valid from 0 to 2^64 - 1, so no outcome depends on the
// clock. The driver never calls mls.NewClient, which stamps a KeyPackage's
// lifetime from the clock.
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/tmc/mls"
)

// client is a named client.
type client struct {
	// suite is the client's cipher suite.
	suite mls.CipherSuite
	// sigPriv is the signature private key.
	sigPriv []byte
	// sigPub is the signature public key.
	sigPub mls.SignaturePublicKey
	// credential is the basic credential, whose identity is the client's
	// name.
	credential mls.Credential
	// keyPackage is the latest KeyPackage with its private keys, once
	// generated. tmc/mls models one KeyPackage as one mls.Client.
	keyPackage *mls.Client
	// member is the mls.Client the group was created or joined with; the
	// group refers to it for its settings, such as PublicHandshake.
	member *mls.Client
	// group is the group state, once created or joined.
	group *mls.Group
	// pending is the next state of a commit the client sent, until it is
	// merged.
	pending *mls.Group
	// psks are the external pre-shared keys the client holds, by PSK ID.
	psks map[string][]byte
}

// clients are the named clients.
var clients = map[string]*client{}

// errUsage reports a malformed request.
var errUsage = errors.New("malformed request")

// encodeHex encodes hex, "-" for nothing.
func encodeHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

// decodeHex decodes hex, "-" for nothing.
func decodeHex(s string) ([]byte, error) {
	if s == "-" {
		return nil, nil
	}
	return hex.DecodeString(s)
}

// word returns the i-th word of a request, or an error if it has fewer.
func word(w []string, i int) (string, error) {
	if i >= len(w) {
		return "", fmt.Errorf("%w: missing argument %d", errUsage, i)
	}
	return w[i], nil
}

// wordOr returns the i-th word of a request, or fallback if there is none.
func wordOr(w []string, i int, fallback string) string {
	if i < len(w) {
		return w[i]
	}
	return fallback
}

// public parses a wire-format word, "public" or "private", and reports
// whether it is "public".
func public(wire string) (bool, error) {
	switch wire {
	case "public":
		return true, nil
	case "private":
		return false, nil
	}
	return false, fmt.Errorf("%w: unknown wire format %s", errUsage, wire)
}

// message decodes an MLSMessage from hex and checks its wire format; a
// zero want accepts any.
func message(s string, want mls.WireFormat) (*mls.Message, error) {
	b, err := decodeHex(s)
	if err != nil {
		return nil, err
	}
	var m mls.Message
	if err := mls.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if want != 0 && m.WireFormat != want {
		return nil, fmt.Errorf("unexpected wire format %d", m.WireFormat)
	}
	return &m, nil
}

// encode encodes an MLSMessage as hex.
func encode(m *mls.Message) (string, error) {
	b, err := mls.Marshal(m)
	if err != nil {
		return "", err
	}
	return encodeHex(b), nil
}

// lookup returns the client named name.
func lookup(name string) (*client, error) {
	c, ok := clients[name]
	if !ok {
		return nil, fmt.Errorf("no client %s", name)
	}
	return c, nil
}

// inGroup returns the client's group state, or an error if it is in no
// group.
func (c *client) inGroup() (*mls.Group, error) {
	if c.group == nil {
		return nil, errors.New("the client is in no group")
	}
	return c.group, nil
}

// setWire makes the client's handshake messages PublicMessages or
// PrivateMessages, as the wire-format word asks.
func (c *client) setWire(wire string) error {
	p, err := public(wire)
	if err != nil {
		return err
	}
	c.member.PublicHandshake = p
	return nil
}

// psk returns the external pre-shared key named by id, if the client
// holds it; tmc/mls asks it for every external PSK a commit or Welcome
// names.
func (c *client) psk(id mls.PreSharedKeyID) ([]byte, error) {
	if id.Type == mls.PSKTypeExternal {
		if secret, ok := c.psks[string(id.PSKID)]; ok {
			return secret, nil
		}
	}
	return nil, mls.ErrUnknownPSK
}

// extensions decodes an encoded extension list from hex, "-" for none.
func extensions(s string) (mls.Extensions, error) {
	b, err := decodeHex(s)
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var es mls.Extensions
	if err := mls.Unmarshal(b, &es); err != nil {
		return nil, err
	}
	return es, nil
}

// newKeyPackage generates a KeyPackage, kept with its private keys as the
// client's latest. Its leaf is valid at every time (0 to 2^64 - 1) and has
// the default capabilities: version 1.0, the client's suite and the basic
// credential, plus the extension types in listed. The KeyPackage carries
// the extensions in kpExtensions, which tmc/mls signs without checking.
func (c *client) newKeyPackage(listed []mls.ExtensionType, kpExtensions mls.Extensions) (*mls.Client, error) {
	initPriv, initPub, err := c.suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	encPriv, encPub, err := c.suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	kp := &mls.KeyPackage{
		Version:     mls.Version10,
		CipherSuite: c.suite,
		InitKey:     initPub,
		LeafNode: mls.LeafNode{
			EncryptionKey: encPub,
			SignatureKey:  c.sigPub,
			Credential:    c.credential,
			Capabilities: mls.Capabilities{
				Versions:     []mls.ProtocolVersion{mls.Version10},
				CipherSuites: []mls.CipherSuite{c.suite},
				Credentials:  []mls.CredentialType{c.credential.Type},
				Extensions:   listed,
			},
			Source:   mls.LeafNodeSourceKeyPackage,
			Lifetime: mls.Lifetime{NotBefore: 0, NotAfter: math.MaxUint64},
		},
		Extensions: kpExtensions,
	}
	if err := kp.LeafNode.Sign(c.suite, c.sigPriv, nil, 0); err != nil {
		return nil, err
	}
	if err := kp.Sign(c.sigPriv); err != nil {
		return nil, err
	}
	c.keyPackage = &mls.Client{
		CipherSuite:    c.suite,
		KeyPackage:     kp,
		InitPriv:       initPriv,
		EncryptionPriv: encPriv,
		SignaturePriv:  c.sigPriv,
		PSK:            c.psk,
	}
	return c.keyPackage, nil
}

// smallOrderKey is the encoding of the Ed25519 identity point, a point of
// small order (y = 1).
var smallOrderKey = append([]byte{1}, make([]byte, 31)...)

// forgedSignature is the Ed25519 signature R = identity, s = 0. Under
// smallOrderKey it satisfies the verification equation [s]B = R + [k]A for
// every message, as [k] of the identity is the identity: RFC 8032's
// verification accepts it, and only a verifier that refuses small-order
// keys (or ed25519-dalek's verify_strict) does not.
var forgedSignature = append(append([]byte{1}, make([]byte, 31)...), make([]byte, 32)...)

// forgedKeyPackage builds a KeyPackage for the client whose signature key
// is smallOrderKey and whose leaf and KeyPackage signatures are both
// forgedSignature, made without any private signature key. Its init and
// encryption keys are fresh; it is not kept.
func (c *client) forgedKeyPackage() (*mls.KeyPackage, error) {
	_, initPub, err := c.suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	_, encPub, err := c.suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &mls.KeyPackage{
		Version:     mls.Version10,
		CipherSuite: c.suite,
		InitKey:     initPub,
		LeafNode: mls.LeafNode{
			EncryptionKey: encPub,
			SignatureKey:  smallOrderKey,
			Credential:    c.credential,
			Capabilities: mls.Capabilities{
				Versions:     []mls.ProtocolVersion{mls.Version10},
				CipherSuites: []mls.CipherSuite{c.suite},
				Credentials:  []mls.CredentialType{c.credential.Type},
			},
			Source:    mls.LeafNodeSourceKeyPackage,
			Lifetime:  mls.Lifetime{NotBefore: 0, NotAfter: math.MaxUint64},
			Signature: forgedSignature,
		},
		Signature: forgedSignature,
	}, nil
}

// enter puts the client in group g, run under member.
func (c *client) enter(member *mls.Client, g *mls.Group) {
	c.member = member
	c.group = g
	c.pending = nil
}

// commit commits extra by value and every proposal the client has seen
// by reference, with a path (tmc/mls always sends one), holding the next
// state until "merge"; returns the commit and Welcome ("-" if it adds no
// one). The Welcome's GroupInfo carries the ratchet tree.
func (c *client) commit(extra []*mls.Proposal, wire string) ([]string, error) {
	g, err := c.inGroup()
	if err != nil {
		return nil, err
	}
	if err := c.setWire(wire); err != nil {
		return nil, err
	}
	next, commit, welcome, err := g.Commit(extra)
	if err != nil {
		return nil, err
	}
	c.pending = next
	commitHex, err := encode(commit)
	if err != nil {
		return nil, err
	}
	welcomeHex := "-"
	if welcome != nil {
		if welcomeHex, err = encode(welcome); err != nil {
			return nil, err
		}
	}
	return []string{commitHex, welcomeHex}, nil
}

// propose sends p as the wire-format word asks; tmc/mls keeps its own
// proposal for a commit, so no echo from a delivery service is needed.
func (c *client) propose(p *mls.Proposal, wire string) ([]string, error) {
	g, err := c.inGroup()
	if err != nil {
		return nil, err
	}
	if err := c.setWire(wire); err != nil {
		return nil, err
	}
	m, err := g.Propose(p)
	if err != nil {
		return nil, err
	}
	s, err := encode(m)
	if err != nil {
		return nil, err
	}
	return []string{s}, nil
}

// handle processes a framed message in the client's group and returns the
// words of the reply: "application" and the data, "proposal", "commit"
// and the new epoch, or "removed".
func (c *client) handle(m *mls.Message) ([]string, error) {
	if m.WireFormat != mls.WireFormatPublicMessage && m.WireFormat != mls.WireFormatPrivateMessage {
		return nil, fmt.Errorf("cannot handle wire format %d", m.WireFormat)
	}
	g, err := c.inGroup()
	if err != nil {
		return nil, err
	}
	next, content, err := g.Handle(m)
	if errors.Is(err, mls.ErrRemoved) {
		c.member = nil
		c.group = nil
		c.pending = nil
		return []string{"removed"}, nil
	}
	if err != nil {
		return nil, err
	}
	switch content.Content.ContentType {
	case mls.ContentTypeApplication:
		if m.WireFormat != mls.WireFormatPrivateMessage {
			return nil, errors.New("application data as a PublicMessage")
		}
		return []string{"application", encodeHex(content.Content.ApplicationData)}, nil
	case mls.ContentTypeProposal:
		if next != g {
			return nil, errors.New("tmc/mls moved to a new epoch on a proposal")
		}
		return []string{"proposal"}, nil
	case mls.ContentTypeCommit:
		if next == g {
			return nil, errors.New("tmc/mls stayed in its epoch on a commit")
		}
		c.group = next
		c.pending = nil
		return []string{"commit", strconv.FormatUint(next.Epoch(), 10)}, nil
	}
	return nil, errors.New("unexpected content type")
}

// leafIndex parses a leaf index.
func leafIndex(s string) (uint32, error) {
	i, err := strconv.ParseUint(s, 10, 32)
	return uint32(i), err
}

// run runs one request and returns the words of the reply after "ok".
func run(w []string) ([]string, error) {
	command, err := word(w, 0)
	if err != nil {
		return nil, err
	}
	if command == "client" {
		name, err := word(w, 1)
		if err != nil {
			return nil, err
		}
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return nil, err
		}
		suite := mls.CipherSuite(n)
		sigPriv, sigPub, err := suite.GenerateSignatureKeyPair()
		if err != nil {
			return nil, err
		}
		clients[name] = &client{
			suite:      suite,
			sigPriv:    sigPriv,
			sigPub:     sigPub,
			credential: mls.Credential{Type: mls.CredentialTypeBasic, Identity: []byte(name)},
		}
		return nil, nil
	}
	if command == "verify-label" {
		// VerifyWithLabel (RFC 9420 section 5.1.2) with no client and no
		// group, so that a signature implementations may judge
		// differently can be put to each in isolation. tmc/mls prepends
		// "MLS 1.0 " itself, so the label arrives without it.
		n, err := strconv.ParseUint(w[1], 10, 16)
		if err != nil {
			return nil, err
		}
		pub, err := hex.DecodeString(w[2])
		if err != nil {
			return nil, err
		}
		content, err := hex.DecodeString(w[4])
		if err != nil {
			return nil, err
		}
		sig, err := hex.DecodeString(w[5])
		if err != nil {
			return nil, err
		}
		ok := mls.CipherSuite(n).VerifyWithLabel(pub, w[3], content, sig) == nil
		return []string{strconv.FormatBool(ok)}, nil
	}
	name, err := word(w, 1)
	if err != nil {
		return nil, err
	}
	c, err := lookup(name)
	if err != nil {
		return nil, err
	}
	switch command {
	case "keypackage":
		kpExtensions, err := extensions(wordOr(w, 2, "-"))
		if err != nil {
			return nil, err
		}
		kp, err := c.newKeyPackage(nil, kpExtensions)
		if err != nil {
			return nil, err
		}
		s, err := encode(&mls.Message{Version: mls.Version10, WireFormat: mls.WireFormatKeyPackage, KeyPackage: kp.KeyPackage})
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	case "create":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		groupID, err := decodeHex(s)
		if err != nil {
			return nil, err
		}
		// The group context extensions; the creator's leaf lists
		// every non-default type among them.
		groupExtensions, err := extensions(wordOr(w, 3, "-"))
		if err != nil {
			return nil, err
		}
		var listed []mls.ExtensionType
		for _, e := range groupExtensions {
			if e.Type > mls.ExtensionTypeExternalSenders {
				listed = append(listed, e.Type)
			}
		}
		kp, err := c.newKeyPackage(listed, nil)
		if err != nil {
			return nil, err
		}
		g, err := kp.NewGroup(groupID, groupExtensions)
		if err != nil {
			return nil, err
		}
		c.enter(kp, g)
		return nil, nil
	case "join":
		if c.keyPackage == nil {
			return nil, errors.New("the client has no KeyPackage")
		}
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		m, err := message(s, mls.WireFormatWelcome)
		if err != nil {
			return nil, err
		}
		g, err := c.keyPackage.Join(m.Welcome, nil)
		if err != nil {
			return nil, err
		}
		c.enter(c.keyPackage, g)
		return []string{strconv.FormatUint(g.Epoch(), 10)}, nil
	case "add":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		m, err := message(s, mls.WireFormatKeyPackage)
		if err != nil {
			return nil, err
		}
		add := &mls.Proposal{Type: mls.ProposalTypeAdd, Add: &mls.Add{KeyPackage: *m.KeyPackage}}
		return c.commit([]*mls.Proposal{add}, wordOr(w, 3, "private"))
	case "remove":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		i, err := leafIndex(s)
		if err != nil {
			return nil, err
		}
		remove := &mls.Proposal{Type: mls.ProposalTypeRemove, Remove: &mls.Remove{Removed: i}}
		return c.commit([]*mls.Proposal{remove}, wordOr(w, 3, "private"))
	case "commit":
		return c.commit(nil, wordOr(w, 2, "private"))
	case "psk":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		id, err := decodeHex(s)
		if err != nil {
			return nil, err
		}
		if s, err = word(w, 3); err != nil {
			return nil, err
		}
		secret, err := decodeHex(s)
		if err != nil {
			return nil, err
		}
		if c.psks == nil {
			c.psks = map[string][]byte{}
		}
		c.psks[string(id)] = secret
		return nil, nil
	case "commit-psk":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		id, err := decodeHex(s)
		if err != nil {
			return nil, err
		}
		// tmc/mls gives the proposal a fresh nonce.
		psk := &mls.Proposal{Type: mls.ProposalTypePreSharedKey, PreSharedKey: &mls.PreSharedKey{
			PSK: mls.PreSharedKeyID{Type: mls.PSKTypeExternal, PSKID: id},
		}}
		return c.commit([]*mls.Proposal{psk}, wordOr(w, 3, "private"))
	case "commit-gce":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		groupExtensions, err := extensions(s)
		if err != nil {
			return nil, err
		}
		gce := &mls.Proposal{Type: mls.ProposalTypeGroupContextExtensions, GroupContextExtensions: &mls.GroupContextExtensions{
			Extensions: groupExtensions,
		}}
		return c.commit([]*mls.Proposal{gce}, wordOr(w, 3, "private"))
	case "forged-keypackage":
		kp, err := c.forgedKeyPackage()
		if err != nil {
			return nil, err
		}
		s, err := encode(&mls.Message{Version: mls.Version10, WireFormat: mls.WireFormatKeyPackage, KeyPackage: kp})
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	case "merge":
		if c.pending == nil {
			return nil, errors.New("the client has no commit to merge")
		}
		c.group = c.pending
		c.pending = nil
		return []string{strconv.FormatUint(c.group.Epoch(), 10)}, nil
	case "handle":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		m, err := message(s, 0)
		if err != nil {
			return nil, err
		}
		return c.handle(m)
	case "send":
		g, err := c.inGroup()
		if err != nil {
			return nil, err
		}
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		data, err := decodeHex(s)
		if err != nil {
			return nil, err
		}
		m, err := g.Protect(nil, data)
		if err != nil {
			return nil, err
		}
		out, err := encode(m)
		if err != nil {
			return nil, err
		}
		return []string{out}, nil
	case "update":
		g, err := c.inGroup()
		if err != nil {
			return nil, err
		}
		if err := c.setWire(wordOr(w, 2, "public")); err != nil {
			return nil, err
		}
		current := g.Tree.Leaf(g.Index)
		if current == nil {
			return nil, errors.New("the client's own leaf is blank")
		}
		encPriv, encPub, err := c.suite.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		leaf := mls.LeafNode{
			EncryptionKey: encPub,
			SignatureKey:  current.SignatureKey,
			Credential:    current.Credential,
			Capabilities:  current.Capabilities,
			Source:        mls.LeafNodeSourceUpdate,
			Extensions:    current.Extensions,
		}
		if err := leaf.Sign(c.suite, c.sigPriv, g.Context.GroupID, g.Index); err != nil {
			return nil, err
		}
		// "badsig" spoils the leaf's signature, as a caller that signed
		// the wrong content or with the wrong key would.
		if wordOr(w, 3, "") == "badsig" {
			leaf.Signature[0] ^= 1
		}
		m, err := g.ProposeUpdate(&leaf, encPriv)
		if err != nil {
			return nil, err
		}
		s, err := encode(m)
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	case "propose-remove":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		i, err := leafIndex(s)
		if err != nil {
			return nil, err
		}
		remove := &mls.Proposal{Type: mls.ProposalTypeRemove, Remove: &mls.Remove{Removed: i}}
		return c.propose(remove, wordOr(w, 3, "public"))
	case "state":
		g, err := c.inGroup()
		if err != nil {
			return nil, err
		}
		exported, err := g.Export("interop", []byte("ctx"), 32)
		if err != nil {
			return nil, err
		}
		return []string{strconv.FormatUint(g.Epoch(), 10), encodeHex(g.EpochAuthenticator()), encodeHex(exported)}, nil
	case "group-info":
		g, err := c.inGroup()
		if err != nil {
			return nil, err
		}
		m, err := g.GroupInfo()
		if err != nil {
			return nil, err
		}
		s, err := encode(m)
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	case "external-join":
		s, err := word(w, 2)
		if err != nil {
			return nil, err
		}
		m, err := message(s, mls.WireFormatGroupInfo)
		if err != nil {
			return nil, err
		}
		kp, err := c.newKeyPackage(nil, nil)
		if err != nil {
			return nil, err
		}
		g, commit, err := kp.JoinExternal(m.GroupInfo, nil, nil)
		if err != nil {
			return nil, err
		}
		c.enter(kp, g)
		out, err := encode(commit)
		if err != nil {
			return nil, err
		}
		return []string{out}, nil
	}
	return nil, fmt.Errorf("%w: unknown command %s", errUsage, command)
}

// main answers requests from standard input, one line each, until it ends.
func main() {
	in := bufio.NewScanner(os.Stdin)
	// A request carries whole MLSMessages in hex, longer than the
	// scanner's default 64 KiB line limit allows for in larger groups.
	in.Buffer(make([]byte, 0, 1<<20), 1<<26)
	out := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		words, err := run(strings.Fields(in.Text()))
		reply := "ok"
		if err != nil {
			reply = "err " + strings.ReplaceAll(err.Error(), "\n", " ")
		} else {
			for _, w := range words {
				reply += " " + w
			}
		}
		fmt.Fprintln(out, reply)
		if err := out.Flush(); err != nil {
			fmt.Fprintln(os.Stderr, "cannot write a reply:", err)
			os.Exit(1)
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "cannot read a request:", err)
		os.Exit(1)
	}
}

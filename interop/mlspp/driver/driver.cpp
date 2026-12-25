// A line-oriented driver for Cisco's MLSpp, so that Rust tests can use it
// as an interoperability oracle. It speaks the same protocol as the bcmls
// and ts-mls drivers.
//
// Each request is one line: a command and its arguments, binary values in
// hex ("-" for none). Each reply is one line: "ok" and words, or "err" and
// a message. Clients are named; each holds a signature key pair, its latest
// KeyPackage and private keys, its group state, the next state of a commit
// it sent until that commit is merged, the proposals it has seen in the
// current epoch, and the Tombstone of a ReInit commit it has followed.
//
// The driver itself reads no clock and draws no randomness beyond asking
// MLSpp for keys and leaf secrets. MLSpp reads the system clock in one
// place, to refuse an expired KeyPackage when proposing to add it
// (State::add_proposal); every leaf here and in the tests is valid from 0
// to 2^64 - 1 (MLSpp's Lifetime::create_default), so no outcome depends on
// the clock.

#include <mls/crypto.h>
#include <mls/messages.h>
#include <mls/state.h>

#include <cstdint>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace mls;

namespace {

/// A KeyPackage with its private keys.
struct OwnKeyPackage
{
  /// The HPKE private key of the KeyPackage's init_key.
  HPKEPrivateKey init_priv;
  /// The HPKE private key of the leaf's encryption_key.
  HPKEPrivateKey leaf_priv;
  /// The KeyPackage.
  KeyPackage key_package;
};

/// A proposal the client has seen in the current epoch, with its reference.
struct SeenProposal
{
  /// The proposal's reference (RFC 9420 Section 5.2).
  ProposalRef ref;
  /// The proposal.
  Proposal proposal;
};

/// A named client.
struct Client
{
  /// The cipher suite.
  CipherSuite suite;
  /// The signature private key.
  SignaturePrivateKey sig_priv;
  /// The basic credential, whose identity is the client's name.
  Credential credential;
  /// The latest KeyPackage, once generated.
  std::optional<OwnKeyPackage> key_package;
  /// The group state, once created or joined.
  std::optional<State> state;
  /// The next state of a commit the client sent, until it is merged.
  std::optional<State> pending;
  /// The proposals the client has handled in the current epoch, so that
  /// the driver can tell whether a commit removes the client: MLSpp
  /// cannot process such a commit (it has no notion of being removed) and
  /// keeps its own cache private.
  std::vector<SeenProposal> proposals;
  /// The Tombstone of the ReInit commit the client followed last, until
  /// it joins the new group. A pointer, since a Tombstone cannot be
  /// assigned.
  std::unique_ptr<State::Tombstone> tombstone;
};

/// The named clients.
std::map<std::string, Client> clients;

/// Encodes hex, "-" for nothing.
std::string
hex(const bytes& b)
{
  if (b.empty()) {
    return "-";
  }
  return to_hex(b);
}

/// Decodes hex, "-" for nothing.
///
/// Throws std::invalid_argument if `s` is not hex.
bytes
unhex(const std::string& s)
{
  if (s == "-") {
    return {};
  }
  if (s.size() % 2 != 0 ||
      s.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
    throw std::invalid_argument("not hex: " + s);
  }
  return from_hex(s);
}

/// Returns the `i`th word of a request.
///
/// Throws std::invalid_argument if the request has fewer words.
const std::string&
word(const std::vector<std::string>& w, size_t i)
{
  if (i >= w.size()) {
    throw std::invalid_argument("missing argument " + std::to_string(i));
  }
  return w[i];
}

/// Returns the `i`th word of a request, or `fallback` if there is none.
std::string
word_or(const std::vector<std::string>& w, size_t i, const std::string& fallback)
{
  return i < w.size() ? w[i] : fallback;
}

/// Parses a wire-format word: "public" or "private".
///
/// Throws std::invalid_argument for any other word.
bool
encrypted(const std::string& wire)
{
  if (wire == "public") {
    return false;
  }
  if (wire == "private") {
    return true;
  }
  throw std::invalid_argument("unknown wire format " + wire);
}

/// Decodes an MLSMessage from hex.
MLSMessage
message(const std::string& s)
{
  return tls::get<MLSMessage>(unhex(s));
}

/// Decodes an MLSMessage from hex and checks its wire format.
///
/// Throws std::invalid_argument if it has another wire format.
MLSMessage
message_of(const std::string& s, WireFormat wire_format)
{
  auto m = message(s);
  if (m.wire_format() != wire_format) {
    throw std::invalid_argument("unexpected wire format " +
                                std::to_string(uint16_t(m.wire_format())));
  }
  return m;
}

/// Encodes an MLSMessage as hex.
std::string
encode(const MLSMessage& m)
{
  return hex(tls::marshal(m));
}

/// Returns the client named `name`.
///
/// Throws std::invalid_argument if there is none.
Client&
client(const std::string& name)
{
  auto it = clients.find(name);
  if (it == clients.end()) {
    throw std::invalid_argument("no client " + name);
  }
  return it->second;
}

/// Returns the client's group state.
///
/// Throws std::invalid_argument if the client is in no group.
State&
group(Client& c)
{
  if (!c.state) {
    throw std::invalid_argument("the client is in no group");
  }
  return *c.state;
}

/// Generates a KeyPackage, kept with its private keys as the client's
/// latest. Its leaf is valid at every time and carries MLSpp's default
/// capabilities, with MLSpp's random GREASE values (RFC 9420 Section 13.5).
const OwnKeyPackage&
new_key_package(Client& c)
{
  auto init_priv = HPKEPrivateKey::generate(c.suite);
  auto leaf_priv = HPKEPrivateKey::generate(c.suite);
  auto leaf = LeafNode(c.suite,
                       leaf_priv.public_key,
                       c.sig_priv.public_key,
                       c.credential,
                       Capabilities::create_default(),
                       Lifetime::create_default(),
                       {},
                       c.sig_priv);
  auto kp = KeyPackage(c.suite, init_priv.public_key, leaf, {}, c.sig_priv);
  c.key_package = OwnKeyPackage{ init_priv, leaf_priv, kp };
  return *c.key_package;
}

/// A fresh leaf secret for a commit's UpdatePath.
bytes
leaf_secret(const Client& c)
{
  return random_bytes(c.suite.secret_size());
}

/// Commits `extra` by value and every cached proposal by reference,
/// holding the next state until "merge"; returns the commit and Welcome
/// ("-" if it adds no one). `path` forces an UpdatePath where MLSpp would
/// otherwise omit it. The Welcome's GroupInfo carries the ratchet tree.
std::vector<std::string>
commit(Client& c, std::vector<Proposal> extra, const std::string& wire, bool path)
{
  auto opts = CommitOpts{ std::move(extra), true, path, {} };
  auto [commit_msg, welcome, next] = group(c).commit(
    leaf_secret(c), opts, MessageOpts{ encrypted(wire), {}, 0 });
  c.pending = std::move(next);
  auto welcome_hex =
    welcome.secrets.empty() ? std::string("-") : encode(MLSMessage(welcome));
  return { encode(commit_msg), welcome_hex };
}

/// Returns whether `commit` removes the client's own leaf, resolving
/// references against the proposals the client has seen. A reference the
/// client has not seen is left for MLSpp to refuse.
bool
removes_me(const Client& c, const Commit& commit)
{
  const auto me = c.state->index();
  for (const auto& id : commit.proposals) {
    const Proposal* proposal = nullptr;
    if (var::holds_alternative<Proposal>(id.content)) {
      proposal = &var::get<Proposal>(id.content);
    } else {
      const auto& ref = var::get<ProposalRef>(id.content);
      for (const auto& seen : c.proposals) {
        if (seen.ref == ref) {
          proposal = &seen.proposal;
        }
      }
    }
    if (proposal != nullptr &&
        var::holds_alternative<Remove>(proposal->content) &&
        var::get<Remove>(proposal->content).removed == me) {
      return true;
    }
  }
  return false;
}

/// Moves the client to `next`, a new epoch: proposals of the old epoch are
/// void, and so is any commit of its own it had not merged.
void
advance(Client& c, State next)
{
  c.state = std::move(next);
  c.pending.reset();
  c.proposals.clear();
}

/// Processes a framed message in the client's group and returns the words
/// of the reply: "application" and the data, "proposal", "commit" and the
/// new epoch, or "removed".
///
/// The client's own proposal is processed like any other: MLSpp caches a
/// proposal only when it handles one, so a sender must handle the delivery
/// service's echo of its own proposal before committing it. A commit that
/// removes the client is reported as "removed" once MLSpp has checked its
/// signature and membership tag or decrypted it: MLSpp refuses to process
/// such a commit ("Invalid proposal list", see interop/README.md,
/// Findings), and a removed member could not verify the confirmation tag
/// of an epoch it has no secrets for anyway.
std::vector<std::string>
handle(Client& c, const MLSMessage& m)
{
  if (m.wire_format() != WireFormat::mls_public_message &&
      m.wire_format() != WireFormat::mls_private_message) {
    throw std::invalid_argument("cannot handle wire format " +
                                std::to_string(uint16_t(m.wire_format())));
  }
  auto& state = group(c);
  const auto validated = state.unwrap(m);
  const auto& content_auth = validated.authenticated_content();
  switch (content_auth.content.content_type()) {
    case ContentType::application: {
      if (m.wire_format() != WireFormat::mls_private_message) {
        throw std::invalid_argument("application data as a PublicMessage");
      }
      const auto& data =
        var::get<ApplicationData>(content_auth.content.content).data;
      return { "application", hex(data) };
    }
    case ContentType::proposal: {
      const auto& proposal = var::get<Proposal>(content_auth.content.content);
      const auto seen = SeenProposal{ c.suite.ref(content_auth), proposal };
      // WORKAROUND: MLSpp refuses a Remove proposal naming the receiving
      // member ("Invalid proposal"), though RFC 9420 Section 12.1.3 makes
      // it valid (see interop/README.md, Findings). The driver keeps it,
      // its signature checked, so that it recognizes the commit removing
      // the client, and still reports MLSpp's refusal.
      if (var::holds_alternative<Remove>(proposal.content) &&
          var::get<Remove>(proposal.content).removed == state.index()) {
        c.proposals.push_back(seen);
      }
      if (state.handle(validated)) {
        throw std::logic_error("MLSpp moved to a new epoch on a proposal");
      }
      c.proposals.push_back(seen);
      return { "proposal" };
    }
    case ContentType::commit: {
      const auto& commit = var::get<Commit>(content_auth.content.content);
      if (removes_me(c, commit)) {
        c.state.reset();
        c.pending.reset();
        c.proposals.clear();
        return { "removed" };
      }
      auto next = state.handle(validated);
      if (!next) {
        throw std::logic_error("MLSpp stayed in its epoch on a commit");
      }
      advance(c, std::move(*next));
      return { "commit", std::to_string(c.state->epoch()) };
    }
    default:
      throw std::invalid_argument("unexpected content type");
  }
}

/// Handles the client's own proposal as the delivery service's echo, so
/// that MLSpp caches it, and returns it in hex.
std::vector<std::string>
echoed(Client& c, const MLSMessage& proposal)
{
  handle(c, proposal);
  return { encode(proposal) };
}

/// Runs one request and returns the words of the reply after "ok".
std::vector<std::string>
run(const std::vector<std::string>& w)
{
  const auto& command = word(w, 0);
  if (command == "verify-label") {
    // VerifyWithLabel (RFC 9420 section 5.1.2) with no client and no
    // group, so that a signature implementations may judge differently
    // can be put to each in isolation. MLSpp prepends "MLS 1.0 "
    // itself, so the label arrives without it.
    auto suite = CipherSuite(CipherSuite::ID(std::stoi(word(w, 1))));
    auto key = SignaturePublicKey{ unhex(word(w, 2)) };
    const auto ok =
      key.verify(suite, word(w, 3), unhex(word(w, 4)), unhex(word(w, 5)));
    return { ok ? "true" : "false" };
  }
  if (command == "client") {
    const auto& name = word(w, 1);
    auto suite = CipherSuite(CipherSuite::ID(std::stoi(word(w, 2))));
    auto sig_priv = SignaturePrivateKey::generate(suite);
    clients.insert_or_assign(name,
                             Client{ suite,
                                     sig_priv,
                                     Credential::basic(from_ascii(name)),
                                     {},
                                     {},
                                     {},
                                     {},
                                     {} });
    return {};
  }
  if (command == "keypackage") {
    const auto& kp = new_key_package(client(word(w, 1)));
    return { encode(MLSMessage(kp.key_package)) };
  }
  if (command == "create") {
    auto& c = client(word(w, 1));
    const auto& kp = new_key_package(c);
    c.state.emplace(unhex(word(w, 2)),
                    c.suite,
                    kp.leaf_priv,
                    c.sig_priv,
                    kp.key_package.leaf_node,
                    ExtensionList{});
    return {};
  }
  if (command == "join") {
    auto& c = client(word(w, 1));
    if (!c.key_package) {
      throw std::invalid_argument("the client has no KeyPackage");
    }
    const auto& kp = *c.key_package;
    const auto m = message_of(word(w, 2), WireFormat::mls_welcome);
    c.state.emplace(kp.init_priv,
                    kp.leaf_priv,
                    c.sig_priv,
                    kp.key_package,
                    var::get<Welcome>(m.message),
                    std::nullopt,
                    std::map<bytes, bytes>{});
    c.pending.reset();
    c.proposals.clear();
    return { std::to_string(c.state->epoch()) };
  }
  if (command == "join-branch") {
    // Joins a subgroup branched from the client's group (RFC 9420
    // Section 11.3) from its Welcome, with the latest KeyPackage; the
    // branch replaces the group.
    auto& c = client(word(w, 1));
    if (!c.key_package) {
      throw std::invalid_argument("the client has no KeyPackage");
    }
    const auto& kp = *c.key_package;
    const auto m = message_of(word(w, 2), WireFormat::mls_welcome);
    auto branch = group(c).handle_branch(kp.init_priv,
                                         kp.leaf_priv,
                                         c.sig_priv,
                                         kp.key_package,
                                         var::get<Welcome>(m.message),
                                         std::nullopt);
    advance(c, std::move(branch));
    return { std::to_string(c.state->epoch()) };
  }
  if (command == "handle-reinit") {
    // Follows a commit covering a ReInit proposal, keeping its Tombstone;
    // the client's group stays in its epoch.
    auto& c = client(word(w, 1));
    c.tombstone = std::make_unique<State::Tombstone>(
      group(c).handle_reinit_commit(message(word(w, 2))));
    return {};
  }
  if (command == "join-reinit") {
    // Joins the group reinitialized from the client's Tombstone (RFC 9420
    // Section 11.2) from its Welcome, with the latest KeyPackage; the new
    // group replaces the old.
    auto& c = client(word(w, 1));
    if (!c.key_package || !c.tombstone) {
      throw std::invalid_argument("the client has no KeyPackage or Tombstone");
    }
    const auto& kp = *c.key_package;
    const auto m = message_of(word(w, 2), WireFormat::mls_welcome);
    auto next = c.tombstone->handle_welcome(kp.init_priv,
                                            kp.leaf_priv,
                                            c.sig_priv,
                                            kp.key_package,
                                            var::get<Welcome>(m.message),
                                            std::nullopt);
    advance(c, std::move(next));
    c.tombstone.reset();
    return { std::to_string(c.state->epoch()) };
  }
  if (command == "add") {
    auto& c = client(word(w, 1));
    const auto m = message_of(word(w, 2), WireFormat::mls_key_package);
    auto add = group(c).add_proposal(var::get<KeyPackage>(m.message));
    return commit(c, { add }, word_or(w, 3, "private"), false);
  }
  if (command == "remove") {
    auto& c = client(word(w, 1));
    auto remove =
      group(c).remove_proposal(LeafIndex(uint32_t(std::stoul(word(w, 2)))));
    return commit(c, { remove }, word_or(w, 3, "private"), true);
  }
  if (command == "commit") {
    return commit(client(word(w, 1)), {}, word_or(w, 2, "private"), true);
  }
  if (command == "merge") {
    auto& c = client(word(w, 1));
    if (!c.pending) {
      throw std::invalid_argument("the client has no commit to merge");
    }
    auto next = std::move(*c.pending);
    advance(c, std::move(next));
    return { std::to_string(c.state->epoch()) };
  }
  if (command == "handle") {
    auto& c = client(word(w, 1));
    return handle(c, message(word(w, 2)));
  }
  if (command == "send") {
    auto& c = client(word(w, 1));
    return { encode(group(c).protect({}, unhex(word(w, 2)), 0)) };
  }
  if (command == "update") {
    auto& c = client(word(w, 1));
    auto opts = MessageOpts{ encrypted(word_or(w, 2, "public")), {}, 0 };
    auto m = group(c).update(HPKEPrivateKey::generate(c.suite), {}, opts);
    return echoed(c, m);
  }
  if (command == "propose-remove") {
    auto& c = client(word(w, 1));
    auto removed = LeafIndex(uint32_t(std::stoul(word(w, 2))));
    auto opts = MessageOpts{ encrypted(word_or(w, 3, "public")), {}, 0 };
    return echoed(c, group(c).remove(removed, opts));
  }
  if (command == "state") {
    auto& state = group(client(word(w, 1)));
    return { std::to_string(state.epoch()),
             hex(state.epoch_authenticator()),
             hex(state.do_export("interop", from_ascii("ctx"), 32)) };
  }
  if (command == "group-info") {
    auto& state = group(client(word(w, 1)));
    return { encode(MLSMessage(state.group_info(true))) };
  }
  if (command == "external-join") {
    auto& c = client(word(w, 1));
    const auto& kp = new_key_package(c);
    const auto m = message_of(word(w, 2), WireFormat::mls_group_info);
    auto [commit_msg, state] =
      State::external_join(leaf_secret(c),
                           c.sig_priv,
                           kp.key_package,
                           var::get<GroupInfo>(m.message),
                           std::nullopt,
                           MessageOpts{ false, {}, 0 },
                           std::nullopt,
                           {});
    advance(c, std::move(state));
    return { encode(commit_msg) };
  }
  throw std::invalid_argument("unknown command " + command);
}

} // namespace

int
main()
{
  std::string line;
  while (std::getline(std::cin, line)) {
    std::vector<std::string> words;
    std::istringstream in(line);
    for (std::string w; in >> w;) {
      words.push_back(w);
    }
    std::string reply;
    try {
      reply = "ok";
      for (const auto& w : run(words)) {
        reply += " " + w;
      }
    } catch (const std::exception& e) {
      reply = std::string("err ") + e.what();
      for (auto& ch : reply) {
        if (ch == '\n') {
          ch = ' ';
        }
      }
    }
    std::cout << reply << std::endl;
  }
  return 0;
}

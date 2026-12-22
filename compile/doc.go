// Package compile turns the materialised network state (core/oplog) into
// the configurations the rest of the system consumes (issue #1; ADR-0027,
// ADR-0029, ADR-0030; docs/CONTROL_PLANE.md §5):
//
//   - NodeSlots (issuer side): the acceptance-window input of one node,
//     bundle.NodeSlots, computed from User, Device and AwgLease state and
//     pseudo_secret (spec/bundle §4.1.1);
//   - DesiredNode (node side): node.DesiredNode (contract C8) from the
//     node's own Node, TransportProfile and Network state, its NodeSlots and
//     its K_N[g] keys;
//   - DeviceBundle (issuer side): a device's bundle.ClientView (through
//     bundle.Project) and its plaintext bundle.DeviceCreds;
//   - Subscribe: third-party subscriptions (vless://, hysteria2://, Xray JSON,
//     sing-box JSON, Clash/mihomo YAML, AWG .conf) derived from a ClientView
//     and its DeviceCreds. RenderSubscription selects one format and returns
//     an error when no entry can be expressed in that format ("awg" returns
//     only the first .conf; use RenderAWG or Subscription.AWG for the others).
//   - PlanLeases (issuer side): the AwgLease ops (grant, relocate after a
//     lost conflict, release) an authority holding awg:lease writes so that
//     every active device slot has an AWG address on every node serving AWG
//     (ADR-0018, ADR-0030, spec/oplog §5.1). FromOplog marks leases that
//     meet the HLC lower bound as Anchored.
//
// Every function is a pure function of its arguments. Nothing here reads the
// clock, the network, the filesystem or global randomness: the current time
// is an argument (Unix seconds), secrets are arguments, and every output list
// is sorted, so equal inputs give byte-identical outputs.
//
// The oplog State only holds the winning value of every field. The window
// and lease rules also need metadata of winning ops (change moments, graces,
// lease HLCs) and inputs that have no entity in the v0 log (Plan, overlay
// keys, chains, tactics). Those come in through the narrow Meta,
// IssuerSecrets, Overlay and ViewInput structs; see FromOplog.
//
// # Third-party subscriptions
//
// Subscribe emits third-party formats under conservative compatibility rules:
//
//   - Hysteria2 TLS pinning: hysteria2:// links pin the leaf certificate via
//     pinSHA256 (hex of Node.hysteria2.cert_sha256). sing-box outbounds pin
//     the DER SubjectPublicKeyInfo via tls.certificate_public_key_sha256
//     (base64 of SHA-256(Node.hysteria2.public_key)), which requires upstream
//     sing-box >= 1.13. Entries without an SPKI pin are omitted from sing-box
//     and listed in Subscription.Skipped; insecure TLS is never emitted in
//     either links or sing-box JSON.
//   - sing-box transport support: upstream sing-box has no xhttp transport, so
//     VLESS+XHTTP entries stay in Links and are excluded from SingBox (listed
//     in Skipped).
//   - AmneziaWG .conf: only AWG v1.0 obfuscation parameters (Jc, Jmin, Jmax,
//     S1, S2, H1-H4) are emitted. DNS is emitted when the view entry supplies
//     ParamDNS and omitted otherwise (bundle.ClientView has no view-level
//     resolver field yet and entry nodes do not run DNS on AWG host 1).
package compile

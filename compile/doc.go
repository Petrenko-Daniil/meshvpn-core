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
//   - Subscribe: third-party subscriptions (vless://, hysteria2://, AWG
//     .conf, sing-box JSON) derived from a ClientView and its DeviceCreds.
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
package compile

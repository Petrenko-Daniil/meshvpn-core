package importer

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// forbiddenWGInterfaceKeys are wg-quick directives that execute shell commands
// or alter host routing tables and must always be rejected.
var forbiddenWGInterfaceKeys = map[string]bool{
	"preup":      true,
	"postup":     true,
	"predown":    true,
	"postdown":   true,
	"table":      true,
	"saveconfig": true,
}

type wgPeerDraft struct {
	lineNum   int
	publicKey string
	psk       string
	endpoint  string
	keepalive uint16
	errReason string
}

func parseWGConf(body []byte, opts Options) (*Result, error) {
	maxLine := opts.maxLineBytes()
	maxEntries := opts.maxRawEntries()

	const (
		secNone = iota
		secInterface
		secPeer
	)

	section := secNone
	seenInterface := false
	interfaceErr := ""

	var privKey string
	ifaceWG := &WireGuardParams{}

	var (
		peers    []*wgPeerDraft
		curPeer  *wgPeerDraft
		rejected []Rejected
	)

	lineNum := 0
	for rawLine := range bytes.SplitSeq(body, []byte{'\n'}) {
		lineNum++
		line := bytes.TrimRight(rawLine, "\r")
		if len(line) > maxLine {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: fmt.Sprintf("line length %d exceeds limit %d", len(line), maxLine),
			})
			if section == secInterface && interfaceErr == "" {
				interfaceErr = "interface line exceeds maximum length"
			} else if curPeer != nil && curPeer.errReason == "" {
				curPeer.errReason = "peer line exceeds maximum length"
			}
			continue
		}
		if !utf8.Valid(line) {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: "invalid UTF-8",
			})
			if section == secInterface && interfaceErr == "" {
				interfaceErr = "invalid UTF-8 in [Interface]"
			} else if curPeer != nil && curPeer.errReason == "" {
				curPeer.errReason = "invalid UTF-8 in [Peer]"
			}
			continue
		}

		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			secName := strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			switch secName {
			case "interface":
				if seenInterface {
					if interfaceErr == "" {
						interfaceErr = "duplicate [Interface] section"
					}
					rejected = append(rejected, Rejected{
						Index:  lineNum,
						Kind:   "line",
						Reason: "duplicate [Interface] section",
					})
				}
				seenInterface = true
				section = secInterface
				curPeer = nil
			case "peer":
				if len(peers)+1 > maxEntries {
					return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyEntries, len(peers)+1, maxEntries)
				}
				curPeer = &wgPeerDraft{lineNum: lineNum}
				peers = append(peers, curPeer)
				section = secPeer
			default:
				rejected = append(rejected, Rejected{
					Index:  lineNum,
					Kind:   "line",
					Reason: fmt.Sprintf("unknown section %q", trimmed),
				})
				section = secNone
				curPeer = nil
			}
			continue
		}

		keyRaw, valRaw, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: "expected key = value",
			})
			if section == secInterface && interfaceErr == "" {
				interfaceErr = "malformed directive in [Interface]"
			} else if curPeer != nil && curPeer.errReason == "" {
				curPeer.errReason = "malformed directive in [Peer]"
			}
			continue
		}

		key := strings.TrimSpace(keyRaw)
		lk := strings.ToLower(key)
		val := strings.TrimSpace(valRaw)

		switch section {
		case secInterface:
			if forbiddenWGInterfaceKeys[lk] {
				reason := fmt.Sprintf("forbidden [Interface] directive %q", key)
				if interfaceErr == "" {
					interfaceErr = reason
				}
				rejected = append(rejected, Rejected{
					Index:  lineNum,
					Kind:   "line",
					Reason: reason,
				})
				continue
			}
			switch lk {
			case "privatekey":
				k, err := normalizeWGKey(val)
				if err != nil {
					reason := fmt.Sprintf("PrivateKey: %v", err)
					if interfaceErr == "" {
						interfaceErr = reason
					}
					rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: reason})
					continue
				}
				privKey = k
			case "address":
				addrs, err := parseCIDRList(val)
				if err != nil {
					reason := fmt.Sprintf("Address: %v", err)
					if interfaceErr == "" {
						interfaceErr = reason
					}
					rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: reason})
					continue
				}
				ifaceWG.Addresses = append(ifaceWG.Addresses, addrs...)
			case "mtu":
				u, err := strconv.ParseUint(val, 10, 64)
				if err != nil {
					reason := fmt.Sprintf("MTU: invalid integer %q", val)
					if interfaceErr == "" {
						interfaceErr = reason
					}
					rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: reason})
					continue
				}
				mtu, err := validateMTU(u)
				if err != nil {
					if interfaceErr == "" {
						interfaceErr = err.Error()
					}
					rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: err.Error()})
					continue
				}
				ifaceWG.MTU = mtu
			case "dns":
				// Safely strip upstream DNS directive (never trusted for tunnel DNS).
			default:
				if handled, err := applyAWGParam(ifaceWG, lk, val); handled {
					if err != nil {
						if interfaceErr == "" {
							interfaceErr = err.Error()
						}
						rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: err.Error()})
					}
				} else {
					reason := fmt.Sprintf("unknown [Interface] key %q", key)
					if interfaceErr == "" {
						interfaceErr = reason
					}
					rejected = append(rejected, Rejected{Index: lineNum, Kind: "line", Reason: reason})
				}
			}

		case secPeer:
			if curPeer == nil || curPeer.errReason != "" {
				continue
			}
			switch lk {
			case "publickey":
				k, err := normalizeWGKey(val)
				if err != nil {
					curPeer.errReason = fmt.Sprintf("PublicKey: %v", err)
					continue
				}
				curPeer.publicKey = k
			case "presharedkey":
				if val != "" {
					k, err := normalizeWGKey(val)
					if err != nil {
						curPeer.errReason = fmt.Sprintf("PresharedKey: %v", err)
						continue
					}
					curPeer.psk = k
				}
			case "endpoint":
				curPeer.endpoint = val
			case "persistentkeepalive":
				if val != "" {
					u, err := strconv.ParseUint(val, 10, 16)
					if err != nil {
						curPeer.errReason = fmt.Sprintf("PersistentKeepalive: invalid uint16 %q", val)
						continue
					}
					curPeer.keepalive = uint16(u)
				}
			case "allowedips":
				if _, err := parseCIDRList(val); err != nil {
					curPeer.errReason = fmt.Sprintf("AllowedIPs: %v", err)
				}
			default:
				curPeer.errReason = fmt.Sprintf("unknown [Peer] key %q", key)
			}

		default:
			rejected = append(rejected, Rejected{
				Index:  lineNum,
				Kind:   "line",
				Reason: fmt.Sprintf("key %q outside [Interface] or [Peer] section", key),
			})
		}
	}

	if !seenInterface {
		rejected = append(rejected, Rejected{
			Index:  1,
			Kind:   "line",
			Reason: "missing [Interface] section",
		})
		return finalizeResult(FormatWGConf, nil, rejected, opts), nil
	}
	if interfaceErr != "" {
		return finalizeResult(FormatWGConf, nil, rejected, opts), nil
	}
	if privKey == "" {
		rejected = append(rejected, Rejected{
			Index:  1,
			Kind:   "line",
			Reason: "[Interface] missing PrivateKey",
		})
		return finalizeResult(FormatWGConf, nil, rejected, opts), nil
	}
	if err := validateAWGObfs(ifaceWG); err != nil {
		rejected = append(rejected, Rejected{
			Index:  1,
			Kind:   "line",
			Reason: err.Error(),
		})
		return finalizeResult(FormatWGConf, nil, rejected, opts), nil
	}
	if len(peers) == 0 {
		rejected = append(rejected, Rejected{
			Index:  lineNum,
			Kind:   "line",
			Reason: "missing [Peer] section",
		})
		return finalizeResult(FormatWGConf, nil, rejected, opts), nil
	}

	proto := ProtoWireGuard
	if ifaceWG.HasAWG {
		proto = ProtoAWG
	}

	var candidates []Endpoint
	for _, peer := range peers {
		if peer.errReason != "" {
			rejected = append(rejected, Rejected{
				Index:  peer.lineNum,
				Kind:   "peer",
				Reason: peer.errReason,
			})
			continue
		}
		if peer.publicKey == "" {
			rejected = append(rejected, Rejected{
				Index:  peer.lineNum,
				Kind:   "peer",
				Reason: "[Peer] missing PublicKey",
			})
			continue
		}
		if peer.endpoint == "" {
			rejected = append(rejected, Rejected{
				Index:  peer.lineNum,
				Kind:   "peer",
				Reason: "[Peer] missing Endpoint",
			})
			continue
		}
		rawHost, port, err := splitHostPort(peer.endpoint)
		if err != nil {
			rejected = append(rejected, Rejected{
				Index:  peer.lineNum,
				Kind:   "peer",
				Reason: fmt.Sprintf("Endpoint: %v", err),
			})
			continue
		}
		server, err := validateServer(rawHost, opts)
		if err != nil {
			rejected = append(rejected, Rejected{
				Index:  peer.lineNum,
				Kind:   "peer",
				Reason: fmt.Sprintf("Endpoint: %v", err),
			})
			continue
		}

		wgCopy := *ifaceWG
		wgCopy.Addresses = append([]netip.Prefix(nil), ifaceWG.Addresses...)
		if ifaceWG.RawAWGParams != nil {
			wgCopy.RawAWGParams = maps.Clone(ifaceWG.RawAWGParams)
		}
		wgCopy.PersistentKeepalive = peer.keepalive

		ep := Endpoint{
			Protocol: proto,
			Server:   server,
			Port:     port,
			Credentials: Credentials{
				PrivateKey:   privKey,
				PublicKey:    peer.publicKey,
				PresharedKey: peer.psk,
			},
			Transport: Transport{Type: "udp"},
			Security:  Security{Type: "none"},
			WireGuard: &wgCopy,
		}
		ep.Ref = computeRef(&ep)
		candidates = append(candidates, ep)
	}

	return finalizeResult(FormatWGConf, candidates, rejected, opts), nil
}

package parse

import (
	"bytes"
	"slices"
	"strings"
)

// wgStripped are .conf keys dropped without trace (§5.2): they are local
// host configuration or shell hooks and never reach the engine.
var wgStripped = map[string]bool{
	"dns": true, "preup": true, "postup": true, "predown": true, "postdown": true,
	"table": true, "saveconfig": true,
}

type wgPeer struct {
	keys  map[string]string
	extra map[string]string
	err   error
}

func (p *parser) parseWGConf(body []byte) error {
	iface := &WireGuard{}
	var (
		ifaceErr   error
		ifaceExtra = map[string]string{}
		ifaceSeen  = map[string]bool{}
		addrs      []string
		peers      []*wgPeer
		section    string
	)
	setIfaceErr := func(err error) {
		if ifaceErr == nil {
			ifaceErr = err
		}
	}
	lineNo := 0
	for raw := range bytes.SplitSeq(body, []byte{'\n'}) {
		lineNo++
		line := strings.TrimSpace(string(raw))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if len(line) > p.lim.MaxLineBytes {
			p.addErr("line", lineNo, "", fail(CodeLineTooLong, "%d bytes", len(line)))
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(line) {
			case "[interface]":
				section = "interface"
			case "[peer]":
				if err := p.countEntry(); err != nil {
					return err
				}
				section = "peer"
				peers = append(peers, &wgPeer{keys: map[string]string{}, extra: map[string]string{}})
			default:
				section = "unknown"
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		lk := strings.ToLower(key)
		switch section {
		case "interface":
			if !ok {
				setIfaceErr(fail(CodeBadParam, "line %d is not key = value", lineNo))
				continue
			}
			switch {
			case wgStripped[lk]:
			case lk == "address":
				addrs = append(addrs, val)
			case ifaceSeen[lk]:
			case lk == "privatekey":
				ifaceSeen[lk] = true
				k, err := wgKey(val)
				if err != nil {
					setIfaceErr(err)
				}
				iface.PrivateKey = k
			default:
				ifaceSeen[lk] = true
				handled, err := applyWGParam(iface, lk, val)
				if err != nil {
					setIfaceErr(err)
				}
				if !handled {
					ifaceExtra["interface."+key] = val
				}
			}
		case "peer":
			pr := peers[len(peers)-1]
			if !ok {
				if pr.err == nil {
					pr.err = fail(CodeBadParam, "line %d is not key = value", lineNo)
				}
				continue
			}
			switch lk {
			case "allowedips":
			case "publickey", "presharedkey", "endpoint", "persistentkeepalive":
				if _, dup := pr.keys[lk]; !dup {
					pr.keys[lk] = val
				}
			default:
				pr.extra["peer."+key] = val
			}
		}
	}
	if ifaceErr == nil && iface.PrivateKey == "" {
		ifaceErr = fail(CodeBadKey, "missing PrivateKey")
	}
	if ifaceErr == nil {
		ifaceErr = wgAddresses(iface, strings.Join(addrs, ","))
	}
	for i, pr := range peers {
		ep, err := p.wgConfPeer(iface, pr)
		switch {
		case ifaceErr != nil:
			p.addErr("peer", i, "", ifaceErr)
		case err != nil:
			p.addErr("peer", i, "", err)
		default:
			ep.Extra = mergeExtra(ifaceExtra, pr.extra)
			p.res.Endpoints = append(p.res.Endpoints, ep)
		}
	}
	return nil
}

func (p *parser) wgConfPeer(iface *WireGuard, pr *wgPeer) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoWireGuard}
	if pr.err != nil {
		return ep, pr.err
	}
	wg := *iface
	wg.Addresses = slices.Clone(iface.Addresses)
	var err error
	if wg.PublicKey, err = wgKey(pr.keys["publickey"]); err != nil {
		return ep, err
	}
	if psk := pr.keys["presharedkey"]; psk != "" {
		if wg.PresharedKey, err = wgKey(psk); err != nil {
			return ep, err
		}
	}
	if ka, ok := pr.keys["persistentkeepalive"]; ok {
		if _, err := applyWGParam(&wg, "keepalive", ka); err != nil {
			return ep, err
		}
	}
	endpoint := pr.keys["endpoint"]
	if endpoint == "" {
		return ep, fail(CodeBadHost, "missing Endpoint")
	}
	h, port, err := splitHostPort(endpoint)
	if err != nil {
		return ep, err
	}
	if ep.Server, ep.Port, err = p.endpointAddr(h, port, 0); err != nil {
		return ep, err
	}
	if wg.hasAWG() {
		ep.Protocol = ProtoAWG
	}
	ep.WireGuard = &wg
	return ep, nil
}

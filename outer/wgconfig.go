// SPDX-License-Identifier: MIT

package outer

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CheckWireguard validates configuration before the Linux helper changes any
// network state. The helper retains wg-quick's routing, DNS and hook handling.
func CheckWireguard(r io.Reader, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(r, 16*1024*1024+1))
	if err != nil {
		return err
	}
	if len(b) > 16*1024*1024 || !utf8.Valid(b) {
		return errors.New("invalid interface configuration size or encoding")
	}
	section := ""
	seen := make(map[string]bool)
	var private [32]byte
	var peers []PeerConfig
	endpointNames := make(map[string]bool)
	mtu := 1500
	haveInterface := false
	peerIndex := -1
	decode := func(v string) ([32]byte, error) {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) != 32 {
			return [32]byte{}, errors.New("invalid credential encoding")
		}
		return [32]byte(b), nil
	}
	number := func(v string, max uint64, base int) error {
		n, err := strconv.ParseUint(v, base, 64)
		if err != nil || n > max {
			return errors.New("invalid integer")
		}
		return nil
	}
	scan := bufio.NewScanner(strings.NewReader(string(b)))
	scan.Buffer(make([]byte, 4096), 65537)
	for line := 1; scan.Scan(); line++ {
		s := strings.TrimSpace(strings.SplitN(scan.Text(), "#", 2)[0])
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			section = strings.ToLower(s)
			switch section {
			case "[interface]":
				if haveInterface || peerIndex >= 0 {
					return errors.New("repeated or misplaced Interface section")
				}
				haveInterface = true
			case "[peer]":
				if !haveInterface {
					return errors.New("Peer precedes Interface")
				}
				peerIndex++
				if int64(peerIndex) >= c.General.MaxPeers {
					return errors.New("too many peers")
				}
				peers = append(peers, PeerConfig{})
			default:
				return fmt.Errorf("unknown section on line %d", line)
			}
			continue
		}
		key, value, ok := strings.Cut(s, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if !ok || section == "" || value == "" {
			return fmt.Errorf("invalid interface assignment on line %d", line)
		}
		name := fmt.Sprintf("%s.%d.%s", section, peerIndex, key)
		repeated := key == "address" || key == "dns" || key == "allowedips" || key == "preup" || key == "postup" || key == "predown" || key == "postdown"
		if seen[name] && !repeated {
			return fmt.Errorf("repeated %s", key)
		}
		seen[name] = true
		if section == "[interface]" {
			switch key {
			case "privatekey":
				private, err = decode(value)
			case "listenport":
				err = number(value, 65535, 10)
			case "fwmark":
				if value != "off" {
					err = number(value, mathMaxUint32, 0)
				}
			case "mtu":
				mtu, err = strconv.Atoi(value)
				if err == nil {
					err = c.CheckMTU(mtu)
				}
			case "address":
				for _, p := range strings.Split(value, ",") {
					p = strings.TrimSpace(p)
					if strings.Contains(p, "/") {
						_, err = netip.ParsePrefix(p)
					} else {
						_, err = netip.ParseAddr(p)
					}
					if err != nil {
						break
					}
				}
			case "dns":
				for _, p := range strings.Split(value, ",") {
					if strings.TrimSpace(p) == "" {
						err = errors.New("empty DNS entry")
					}
				}
			case "table":
				if value != "auto" && value != "off" {
					err = number(value, mathMaxUint32, 10)
				}
			case "saveconfig":
				if value != "true" && value != "false" {
					err = errors.New("invalid SaveConfig")
				}
			case "preup", "postup", "predown", "postdown":
			default:
				err = errors.New("unknown Interface setting")
			}
		} else {
			p := &peers[peerIndex]
			switch key {
			case "publickey":
				p.Public, err = decode(value)
			case "presharedkey":
				p.PSK, err = decode(value)
			case "allowedips":
				for _, v := range strings.Split(value, ",") {
					_, err = netip.ParsePrefix(strings.TrimSpace(v))
					if err != nil {
						break
					}
				}
			case "persistentkeepalive":
				if value != "off" {
					err = number(value, 65535, 10)
				}
			case "endpoint":
				var host, port string
				host, port, err = net.SplitHostPort(value)
				if err == nil {
					err = number(port, 65535, 10)
					if host == "" || port == "0" {
						err = errors.New("invalid endpoint")
					}
				}
				if c.General.Role == "client" && endpointNames[value] {
					err = errors.New("duplicate endpoint")
				}
				endpointNames[value] = true
				seen[fmt.Sprintf("endpoint.%d", peerIndex)] = true
			default:
				err = errors.New("unknown Peer setting")
			}
		}
		if err != nil {
			return fmt.Errorf("invalid %s on line %d", key, line)
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if !haveInterface || private == [32]byte{} {
		return errors.New("nonzero PrivateKey required")
	}
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return errors.New("invalid PrivateKey")
	}
	local := [32]byte(key.PublicKey().Bytes())
	psks := make(map[[32]byte]bool)
	publics := make(map[[32]byte]bool)
	ids := make(map[[16]byte]bool)
	for i, p := range peers {
		id := PeerIdentifier(p.Public)
		if p.Public == [32]byte{} || p.Public == local || p.PSK == [32]byte{} || publics[p.Public] || psks[p.PSK] || ids[id] {
			return errors.New("invalid or duplicate peer credentials")
		}
		if c.General.Role == "client" && !seen[fmt.Sprintf("endpoint.%d", i)] {
			return errors.New("client peer requires Endpoint")
		}
		publics[p.Public] = true
		psks[p.PSK] = true
		ids[id] = true
	}
	return c.CheckMTU(mtu)
}

const mathMaxUint32 = 1<<32 - 1

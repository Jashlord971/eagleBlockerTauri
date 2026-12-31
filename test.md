# Local DNS: end-to-end test plan

Run these by hand once the local DNS is wired in. None of them belong in unit tests, because they act on the real system.

Resolver code: `src-tauri/src/dns_sinkhole.rs`.

## Safety first (before any test that changes network settings)

1. Save the current DNS settings of every adapter to a file (`Get-DnsClientServerAddress`, and the NRPT rules with `Get-DnsClientNrptRule`).
2. Run the test.
3. Restore the saved settings, even if the test fails halfway.
4. Confirm normal internet works again before moving on.

## Already done (resolver on its own, port 53, real family-filter servers)

| Check | Result |
|---|---|
| Unit tests (all in memory, with a fake upstream and a fake TCP stream; 65 in the whole suite) | Pass |
| The four ignored live checks (real loopback sockets, real family filter) run by hand | Pass |
| `wikipedia.org` through `127.0.0.1:53` | Resolved normally |
| `deep.sub.example.com` (A) | `127.0.0.1` |
| `x.example.com` (AAAA) | `::1` |
| `www.google.com` | `216.239.38.120` (safe-search address) |
| TCP lookup through the resolver | Pass |

## Still to test

### Easy (resolver alone)

| # | Check | How | Expect |
|---|---|---|---|
| 1 | Re-run the live check after the rebase onto main | `cargo test live_check -- --ignored --nocapture` with `EAGLE_DNS_LIVE_BIND=127.0.0.1:53` | Passes |
| 2a | Resolver follows the block list file (done on its own: live edits, broken file keeps blocks) | Re-check once wired in |
| 2 | Heavy load | Script sends a few thousand lookups, blocked and normal mixed | Every blocked name answers the sinkhole address, normal names resolve, no crash, sensible speed |

### Medium (changes the Windows DNS setting; use the safety steps above)

| # | Check | How | Expect |
|---|---|---|---|
| 3 | Windows really uses the resolver | Point the adapter DNS at `127.0.0.1` and `::1`, then `Resolve-DnsName` a blocked subdomain | Sinkhole address |
| 4 | Fallback when the resolver is down | List the family filter as the second DNS server, stop the resolver, look up a normal name | Still resolves through the family filter |
| 5 | Fallback leak | With the resolver up and two DNS servers set, look up a blocked name a few hundred times and count unblocked answers | Zero. If any leak, change how the fallback is set up |
| 6 | Browser uses it | Open a blocked subdomain in Chrome and Edge (browser Secure DNS off) | Blocked page or a failed load |
| 7 | Safe search | Search on Google, Bing, DuckDuckGo and Brave | Safe-search results |
| 8 | Old hosts-file lines | Turn DNS protection on with old safe search lines in the hosts file | The old lines are removed with no extra admin prompt |
| 9 | Turning off | Turn DNS protection off through the delay | Original adapter DNS restored, resolver stopped |

### Blocked page (once built)

| # | Check | Expect |
|---|---|---|
| 10 | `http://` blocked site | Eagle Blocker "blocked" page. Done on its own: real port 80, curl and headless Chrome. Repeat once wired in |
| 11 | `https://` blocked site | Browser certificate warning, site still blocked |
| 12 | Page cannot be used to reach the blocked site | No pass-through |

### Needs the service (Taylor's area)

| # | Check | Expect |
|---|---|---|
| 13 | Service claims port 53 exclusively at boot | Nothing else can bind it |
| 14 | A non-Eagle program holds port 53 | DNS setting points at the family filter and "DNS is off" is flagged |
| 15 | Resolver dies | Service restarts it and the flag clears |
| 16 | Watchdog setting off | App still works with the family-filter fallback |
| 17 | Docker, WSL, Hyper-V or internet sharing hold port 53 | Clear error, fallback to the family filter |

### Known gaps to check at the end

| # | Gap | Note |
|---|---|---|
| 18 | Apps with their own encrypted DNS, or DNS over TLS on port 853, skip the resolver | A firewall rule could cover part of it |
| 19 | VPN and Tor traffic skips the resolver | Separate worry |
| 20 | A newly plugged-in screen, Windows key and similar overlay gaps | Not DNS, tracked in the main worries table |

### Firewall rules (`firewall_rules.rs`)

| # | Check | Expect |
|---|---|---|
| 21 | Rules applied with 1.1.1.1 and 8.8.8.8 allowed, program copies named tor.exe and vpn.exe | 12 rules in the group |
| 22 | DNS over UDP and TCP to a public server not on the allow list | Blocked |
| 23 | DNS to an allowed server and to the family filter | Answered |
| 24 | Port 853 and port 443 to a listed DoH provider | Blocked |
| 25 | Port 443 to an allowed address, and web through an ordinary program | Works |
| 26 | Web through programs named as Tor or VPN apps | Blocked |
| 27 | Rules removed | 0 left, DNS and web work again |

Done by hand on this PC: all of 21 to 27 passed, with the rules removing themselves after 90 seconds.

Still to check once wired in: the plain DNS rule must only be applied after the adapter DNS is set to allowed servers, or lookups stop. Removal must go through the delay. The DoH and VPN port lists need checking against provider documents.

### Wiring (`dns_runtime.rs`), done by hand on this PC

| # | Check | Result |
|---|---|---|
| 28 | Windows DNS set to the local resolver first and the family filter second, both address families, plus the system-wide rule | Passed |
| 29 | Blocked site through the normal Windows DNS client | 127.0.0.1 and ::1, block page 403 shown |
| 30 | 40 fresh blocked subdomains | All 40 answered by the local resolver (test 5) |
| 31 | Site added to or removed from the block list | Applied within seconds |
| 32 | Safe search on, then off | Brave and Yahoo changed as expected. Google and Bing not provable here, the family filter already forces them |
| 33 | Resolver stopped while Windows still points at it | Lookups and web work through the family filter within a few seconds |
| 34 | Original DNS restored | Static IPv4 1.1.1.1 and 8.8.8.8, IPv6 DHCP, 0 Eagle rules left |

Not covered: the app's own turn-on and turn-off buttons and the delay, and the Windows lookup cache can make a safe-search change show late.

### Final end-to-end round, done by hand on this PC

| # | Check | Result |
|---|---|---|
| 2 | Heavy load | 20,000 blocked lookups all answered with the sinkhole (3,000 in about 0.2 s). Normal lookups are forwarded, and when slow forwards fill the 256 slots the extra ones are dropped and the client retries. Blocked names are now answered before the slot limit so a flood cannot push them to the fallback server |
| 6 | Browser uses it | Chrome and Edge resolved a blocked name to 127.0.0.1 through Windows DNS and tried to connect there. `en.wikipedia.org` is on the browsers' HSTS list, so they go to https and are refused |
| 11 | `https://` blocked site | Connection refused, site not reachable. No certificate warning, because nothing listens on port 443 |
| 12 | Page cannot be used to reach the blocked site | Absolute-form requests, use as a proxy, CONNECT tunnels, path tricks and oversized requests all got the Eagle Blocker page, 405/refused or 431. No content from other sites |

Not tested, with reasons:

| # | Check | Why |
|---|---|---|
| 7 | Safe search on Google and Bing | The family filter already forces both, so the resolver's effect cannot be seen. Brave and Yahoo were verified |
| 8 | Safe search with the resolver down, hosts-file lines | Safe search is off in the real app on this PC, so the hosts file has no lines to check, and the test would have changed the real hosts file |
| 6 | Block page rendered in a browser through Windows DNS | Chrome and Edge refuse `example.*` names with ERR_BLOCKED_BY_CLIENT on this PC before connecting. The page was rendered earlier in Chrome by name, and curl through Windows DNS shows it |

### App buttons and the delay, done by hand on this PC (separate build, isolated data folder, 10 second delay)

| # | Check | Result |
|---|---|---|
| 9a | Turn on DNS protection from the app | Windows DNS set local resolver first, family filter second. The app itself held ports 53 and 80 on both address families. Lookups, block page and normal web all correct |
| 9b | Turn off before the delay | Refused with "protective DNS is locked". Protection stayed on |
| 9c | Delay runs | Protection stayed fully on during the countdown, then the setting unlocked |
| 9d | Turn off after the delay | Original DNS restored (IPv4 static 1.1.1.1 and 8.8.8.8, IPv6 DHCP), no Eagle rules left, ports released, web works |
| 9e | Nothing else changed | Startup entry identical before and after, hosts file untouched, test data folder removed |


### Built-in Tor and VPN domain list (`tor_vpn_domains.rs`), done by hand on this PC

| # | Check | Result |
|---|---|---|
| 35 | Listed sites and subdomains, A and AAAA, through the live resolver | torproject.org, dist.torproject.org, www.nordvpn.com, api.mullvad.net, wireguard.com, tailscale.com and openvpn.net all answered with the sinkhole |
| 36 | Look-alike names (mynordvpn.com, nordvpn.com.example.net, notorproject.org) | Not blocked |
| 37 | The user's own list changed underneath | The built-in names stayed blocked while the user's sites were added and removed |
| 38 | Block page for a built-in name | 403 Eagle Blocker page |

The list is built in, always applied while the resolver runs, and cannot be removed from the app. It stops downloads and installs only, not a VPN or Tor that is already installed.

### Add and remove a site from the app, done by hand on this PC (separate build of 01061f3, isolated data folder, 10 second delay)

Run by a subagent, not by me. I checked the end state myself: hosts file hash identical to the original, no leftover test lines, no service, no app process, test data folder removed, startup entry unchanged. The in-app steps below are from the subagent's report and I did not watch them.

| # | Check | Result |
|---|---|---|
| 39 | Add a site | Admin prompt, hosts gained the site and its www line, block data and get_block_data list it. A second add made no new lines |
| 40 | Remove before the delay | Refused: "this website cannot be removed without waiting for the delay" |
| 41 | Remove after the delay | Delay ran, the site was allowed to unblock, removal returned true, hosts lines gone, block data empty |
| 42 | Bad input | "not a site", empty text and names with a newline refused as invalid. A full address with a path was reduced to the host name |
| 43 | Nothing else changed | Hosts file identical to its backup afterwards (same hash), startup entry unchanged, no service installed, test data folder removed |

Note: the app wrote autoStart into the isolated settings on start. The system startup entry stayed the same.

### Firewall lists checked against the providers' own pages (December 2026)

Sources read: developers.cloudflare.com/1.1.1.1/ip-addresses, docs.quad9.net/services, adguard-dns.io/kb/general/dns-providers, cisco.com Umbrella DoH article 224705 and umbrella.cisco.com/doh-help, developers.google.com/speed/public-dns, support.torproject.org and the tor(1) manual (tor 0.4.9), plus VPN vendor pages (NordVPN, Surfshark, CyberGhost, Windscribe, ExpressVPN, SpeedGuide).

| # | Finding | Action |
|---|---|---|
| 44 | Resolver addresses for Cloudflare, Google, Quad9, OpenDNS and AdGuard were right, but the other published variants were missing: Cloudflare malware and families, Quad9 10, 11 and 12, AdGuard unfiltered and family, and OpenDNS IPv6 | Added. The list is now 24 IPv4 and 24 IPv6 addresses, with a test that every published address is present and none repeats |
| 45 | The app's own family filters (CleanBrowsing and OpenDNS FamilyShield) are not in the provider list | Test added so they can never be blocked by it |
| 46 | DoH host names resolve to addresses the providers do not publish as resolver addresses: cloudflare-dns.com 104.16.248.249 and 104.16.249.249, mozilla.cloudflare-dns.com 162.159.61.4 and 172.64.41.4, chrome.cloudflare-dns.com 162.159.61.3 and 172.64.41.3, doh.umbrella.com 146.112.41.5 | Not added. Seen only in a lookup on this PC, and the Cloudflare ones sit in shared address space, so blocking them could also block other sites. Needs the user's decision |
| 47 | Tor ports 9001 and 9030 are example values in Tor's sample config. The daemon's own defaults for ORPort and DirPort are 0 | Kept. They catch relays that use the conventional ports. Tor clients can reach relays on any port, so this rule is partial |
| 48 | VPN ports: OpenVPN UDP and TCP 1194, WireGuard UDP 51820 (the common choice, not an official default), IKE UDP 500, IPsec NAT traversal UDP 4500, L2TP UDP 1701, PPTP TCP 1723 and GRE 47 | Confirmed. Some vendors list L2TP on TCP 1701 too, which is not standard |
| 49 | IPsec uses ESP (IP protocol 50) without UDP in some setups. Many work VPNs use UDP 500 and 4500 | Not added. Blocking 500 and 4500 already also cuts company IPsec VPNs, which the user should know about |

The lists are correct for what the providers publish. They are not complete: a provider not listed, a private DoH server, or a VPN on port 443 still gets through.

### Service, firewall rules and local resolver together, done by hand on this PC (December 2026)

Setup: test service installed from a copy in `C:\Program Files\EagleBlockerWatchdogTest`, the app run from the same copy with its own data folder and its own web view profile, then the app's own commands used for every turn-on and turn-off. Delay set to 10 seconds. Every admin prompt accepted by the user.

| # | Check | Result |
|---|---|---|
| 50 | Turn on Protective DNS with the service installed | Passed. Windows DNS became 127.0.0.1 then the family filter, the app held UDP and TCP 53 and 80 on 127.0.0.1 and ::1, and the service created the 6 DNS rules (plain DNS, DoT, DoQ, DoH) within 8 seconds. The service accepted 127.0.0.1 as a ready DNS server |
| 51 | System lookups while it runs | Passed. example.org resolved, en.wikipedia.org answered 127.0.0.1, the block page answered 403, ordinary web gave 200 |
| 52 | Raw UDP 53 straight to other resolvers | Passed. 9.9.9.9, 1.1.1.1 and 8.8.8.8 got no answer. The family filter 185.228.168.168 and 127.0.0.1 answered. The PowerShell lookup with a chosen server wrongly showed answers from the blocked ones, so only the raw socket result counts |
| 53 | TCP 53, DoT 853 and DoH 443 to listed addresses (9.9.9.9, 1.1.1.1, 9.9.9.11, 8.8.8.8, 9.9.9.10, 94.140.14.140, 1.1.1.2) | Passed. All refused |
| 54 | Another program binding 127.0.0.1:53, UDP and TCP, while the app holds it | Passed. Refused both times |
| 55 | Turn on Settings and App Protection | Passed. The 4 Tor and VPN rules appeared within 3 seconds, 10 rules in total |
| 56 | Tor and VPN rules against the router (192.168.1.1) | TCP 9001, 9030, 1194 and 1723 refused by the firewall. TCP 9002, 9031 and 8081 reached the router and were refused by it, so the rule is limited to the listed ports. The UDP ports could not be told apart because the router sends no reply for any UDP port, listed or not |
| 57 | DoH to addresses that are not in the list: 104.16.248.249, 162.159.61.4, 146.112.41.5, 45.90.28.0 | Open, as expected. The DoH host names (dns.google, cloudflare-dns.com, dns.quad9.net) did not resolve through the family filter, so an app that finds them by name fails, and only an app with a built-in address gets through |
| 58 | Turn off DNS before the delay | Passed. Refused with "protective DNS is locked", all 10 rules stayed |
| 59 | Turn off DNS after the delay | Passed. The 6 DNS rules were removed within 5 seconds and the 4 Tor and VPN rules stayed. Windows DNS went back to static 1.1.1.1 and 8.8.8.8 with IPv6 on DHCP, ports 53 and 80 were released, and web still worked |
| 60 | While the delay ran, rules and the blocked name | Passed. All 10 rules stayed and the blocked name still answered 127.0.0.1 |
| 61 | Turn off Settings and App Protection, before and after the delay | Passed. Refused with "locked" before, the 4 rules held during the delay, and 0 rules left after. No startup entry or scheduled task existed, so the cleanup step ran nothing and the real startup entry was untouched |
| 62 | Remove the service and check the PC | Passed. No service, 0 rules, no `C:\ProgramData\EagleBlocker`, no test folder, no Eagle scheduled task, nothing listening on 53 or 80, no test variable in the user environment, hosts file hash unchanged |

Not covered here: a real browser using its own DoH, Docker, WSL or Hyper-V holding the port, several adapters, an IPv6-only network, a real VPN client, and the turn-off through the app window instead of the command.

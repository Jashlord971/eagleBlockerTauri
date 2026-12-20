# Release checks

Things to test by hand before a release.

## Protective DNS covers a second network adapter

Protective DNS adds a Windows-wide rule (NRPT), so adapters that the app never changed should be filtered too. This has only been imitated by changing the Wi-Fi DNS, not tried with a real second adapter.

- [ ] With only Wi-Fi connected, turn on Protective DNS and approve the admin prompt.
- [ ] Connect a second adapter: a phone with USB tethering, or an Ethernet cable.
- [ ] Turn Wi-Fi off so traffic uses the second adapter.
- [ ] Open `http://exampleadultsite.com` in a new private window. It should be blocked.
- [ ] Turn Protective DNS off the normal way, then open it again. It should load.

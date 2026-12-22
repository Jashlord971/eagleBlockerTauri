# Bundled block lists

The `.bin` files in this folder are compact, sorted 64-bit hashes of domain names taken from The Block List Project
(https://github.com/blocklistproject/Lists). The project's repository is released under the Unlicense (public domain)
and each list header states the MIT licence. Both permit copying, modification and redistribution.

| File | Source list | Entries read | Entries kept |
|---|---|---|---|
| `porn.bin` | porn.txt | 953,393 | 937,160 |
| `ads.bin` | ads.txt | 235,901 | 145,575 |
| `malware.bin` | malware.txt | 2,655,820 | 2,443,707 |
| `gambling.bin` | gambling.txt | 342,623 | 342,619 |

`MANIFEST.json` records the source address, licence, SHA-256 of each source file and the counts for the last build.

`essential.txt` lists domains the generator never lets into a list, together with every parent of them, so a list can
never block them.

`mixed_sites.txt` is maintained by hand. Each line is a host name; the name and all of its subdomains are blocked.

## Regenerating

    node tools/build-blocklists.mjs fetch <folder>
    node tools/build-blocklists.mjs build <folder>

`fetch` downloads the lists named in `tools/blocklist-sources.json` into `<folder>`. `build` reads them from
`<folder>`, drops entries covered by a parent that is already listed, drops anything that would block an essential
domain, and rewrites the `.bin` files and `MANIFEST.json`.

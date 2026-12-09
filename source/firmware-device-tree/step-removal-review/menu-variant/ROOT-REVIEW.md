Root reviewed and reran `check_menu_variant.py`:1,044 native caller comparisons,
512 direct register/flag cases and seven missing-selector refusals pass. Actual
16-byte next and18-byte restore bodies skip pages2/3 to5, preserve other caller
behavior and final restore CMP flags. Source guards and all195 canonical pins
remain unchanged. Object SHA256:
`40fa82e52c8581e68e0122fcabb17d899461c557d20619a91b4544b5d94d962f`.

Accepted only as an isolated offline variant. Code grows8B; no RAM growth.
This does not select a production menu, install complete step retirement or
prove native backend integration/final placement. `flash_ready=false`.

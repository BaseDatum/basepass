# W11 carry-overs (from Private Base desk, 16:41)
- Re-pin privatebase to origin/main ad0dd5e8 (was f7cdcd1a). Share page kit is integrated (link-core viewer_kit, link-viewer kit renderer, CLI kit commands, E7829/E7830, 385 error codes).
- Kit contract changes: palette, image and font names must NOT contain "url" (refused as invalid_name). CSS value grammar now allows "_". A plan node may only be a child of a stack or grid. Audit the CiphArx link.cipharx.com kit for these.
- Kit fonts are AT RISK (font-src 'none', decision D24 may drop them). The CiphArx kit must render correctly with system fonts only. Do not depend on kit fonts.
- Not yet verified by Private Base: a real-browser run (Chromium/Firefox/Safari) and the production viewer deploy.
- Still pending: the sha of the local-vault-feature-set branch (offline extension profile), then the AutoFill switch.

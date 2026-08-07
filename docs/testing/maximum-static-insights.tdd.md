# Maximum static insight pipeline — TDD record

Date: 2026-08-07

Scope: enrich the real static-analysis response without executing uploaded PE files, expose the normalized evidence to React, and validate the complete upload path against `AetherDesk-v74-77.exe`.

## Red-to-green checkpoints

1. Detailed CAPA, FLOSS, DIE, YARA, and correlation contracts were written first. They initially failed because the pipeline returned only summary fields. The implementation added bounded normalized evidence and the tests passed.
2. PE metadata tests were written before the `pefile` adapter. They failed with no header/import/section contract, then passed after the headless parser was added.
3. The evidence-panel rendering test failed before the correlated-evidence UI existed, then passed after the React panel and API types were added.
4. Structured YARA adapter and reviewed-rule compilation tests failed before the isolated worker and bundled rules existed, then passed after implementation.
5. The real AetherDesk run revealed CAPA 9 list-shaped matches. A regression test reproduced the zero-location defect, failed, and passed after the parser accepted both old dictionary and CAPA 9 array shapes.
6. The real detail response revealed that React requested MD5 and SHA-1 while upload stored only SHA-256. An API assertion failed first, then passed after all three hashes were calculated in one streaming read.
7. Automatic `%LOCALAPPDATA%\SentinelForge\tools` discovery was specified with a failing registry test, then implemented and verified with all explicit tool variables removed.

## Final automated evidence

- Backend: 34 tests passed.
- Backend coverage: 88% total; `analysis_pipeline.py` 90%, `main.py` 87%, `pe_metadata.py` 81%, and `tool_runner.py` 92%.
- Frontend: 6 tests passed.
- ESLint: passed.
- TypeScript and Vite production build: passed; 2,406 modules transformed.

## Real static run

The sample was submitted through `POST /api/v1/batch-upload`, polled through `GET /api/v1/analysis/{id}`, and exported through the report endpoint. The worker opened the file as data only and invoked static CLI parsers without a shell. It never launched the PE.

Five external tools completed or were available: CAPA, FLOSS, Detect It Easy, YARA, and SSDeep. PEframe was unavailable because the upstream package does not currently create a valid Windows console entry point; the built-in PE parser supplied its essential structural evidence.

The final run completed in 24.52 seconds and produced a score of 8/100. This low score is a triage heuristic, not a clean-file guarantee. The analysis found four ATT&CK mappings, nine CAPA capabilities with evidence addresses, 395 structured string records, 98 imports, six sections, four compiler/toolchain detections, no bundled YARA match, no extracted network IOC, no overlay, and no suspicious high-entropy or writable/executable section.

Generated reports remain under ignored `analysis_output/` and are never committed with the sample.

## Live IPv4 WebSocket regression

The browser journey at `http://127.0.0.1:5173/upload` initially reproduced a production-visible failure: `POST /api/v1/batch-upload` returned 202, but the progress WebSocket closed with code 4403 because only the `localhost` Vite origin was in the default allowlist. The UI consequently remained at “uploading 2%” while analysis continued on the server.

The integration test `test_progress_socket_accepts_the_default_ipv4_vite_origin` was added and failed with `WebSocketDisconnect(code=4403)`. After adding the exact IPv4 Vite origin to the default allowlist, the same test passed. A second assertion proves that `https://untrusted.example` remains rejected with code 4403.

The repeated browser test then verified visible progress, 100% completion, navigation to the generated detail route, five completed tool cards, one explicit optional-tool limitation, hashes, threat score, ATT&CK mappings, CAPA evidence locations, string search, import and section tables, JSON/PDF/STIX2 report links, dashboard visibility, hunt and compare page loading, and zero browser console errors.

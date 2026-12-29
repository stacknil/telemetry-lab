# Reproduce the v1.3.0 artifact comparison

The [v1.3.0 release](https://github.com/stacknil/telemetry-lab/releases/tag/v1.3.0) lists the nine changed artifacts and their compatibility impact. Use the comparison below to see which files changed and why.

## Compare the two releases

Start in a [development checkout](operator-reproduction.md#install) with both tags available. The commands use a temporary directory and leave the committed examples in place.

```bash
out=$(mktemp -d)
for tag in v1.2 v1.3.0; do
  mkdir "$out/$tag"
  git archive "$tag" -- data/processed 'demos/*/artifacts/*' | tar -xf - -C "$out/$tag"
done
python scripts/artifact_contract_diff.py \
  --expected "$out/v1.2" --actual "$out/v1.3.0" \
  --json-out "$out/diff.json"
```

Exit code `1` means differences were found. The [JSON report](reviewer-artifact-diff.md) should show 20 unchanged text files and nine changed files. Six plots and one placeholder are checked for presence only. Comparing v1.3.0 with itself returns `0`. Exit code `2` indicates a comparison error.

## Read the differences

- Six manifests move from `run-manifest/v1` to `run-manifest/v2`. The aggregate digests stay the same. The new input and configuration maps record exact bytes, including line endings. Use `python scripts/validate_run_manifest.py PATH` to select the matching schema for either version.
- Two JSON files and the Markdown report in the config-change demo now state when no follow-on evidence was attached. The window, findings and counts stay the same.

The five demos still run locally. The default window sample produces 41 events, 24 windows and 12 alerts. The [release checks](v1-readiness-gate.md) compare regenerated outputs with the examples in a single checkout.

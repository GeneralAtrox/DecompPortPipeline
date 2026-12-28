# Carbon steps 3–4 | Local waves and behavioral quarantine

Base commit `85036be29755e49210e189920ec1d93acc14eb47`. All target binaries were static inputs.
No retail program was launched. The original projects passed audit before the run.

## Reproduction

Use the machine compiler registry from `D:\DecompilePipeline\config.local.json`.
The supplied Unsloth server listed no devices. The installed CUDA 12 llama.cpp build
recognized the RTX 5080. These are the measured run settings in PowerShell.

```powershell
$b="$HOME\.lmstudio\extensions\backends"
$env:Path="$b\vendor\win-llama-cuda12-vendor-v2;$env:Path"
$m="$HOME\.lmstudio\models\lmstudio-community\Bonsai-27B-GGUF\Bonsai-27B-Q1_0.gguf"
& "$b\llama.cpp-win-x86_64-nvidia-cuda12-avx2-2.90.0\llama-server.exe" -m $m --alias bonsai --host 127.0.0.1 --port 18080 -ngl 99 --ctx-size 12288 --no-mmap -b 256 -ub 128 -ctk q8_0 -ctv q8_0 -fa on --reasoning off -np 1
```

For each project copy only `project.json`, `labels.tsv`, `include` and, for PS2, `inputs`
to a fresh sibling folder. Relative paths to read-only inputs remain valid.
Use these project and unit pairs in the commands below.

| Original | $q | $u | Retained packet names |
|---|---|---|---|
| D:\BW2\dp_workspace | D:\BW2\carbon85036live | Object | WinBody_004FB460, Get2DRadius |
| D:\PhangradeWork\ps2_slai | D:\PhangradeWork\carbon85036live | main | AllocateEntry, InitializeSprite, SetSpriteTint |

```powershell
python dp.py prepare --project $q --unit $u --limit 5 --no-ghidra
# Apply the packet selection described below before either wave.
foreach ($i in 1,2) {
  python dp.py wave --project $q --unit $u --local-provider llama-server --local-url http://127.0.0.1:18080 --local-model bonsai --json
}
python dp.py audit --project $q
```

Filter the functions array of `.work/prepare/units/$u.json` to the listed names in
packet order and mirror it to `.work/prepare/index.json`. For Get2DRadius and
AllocateEntry use each original project's own `state/best/<name>-*.cpp` as the packet
starter. InitializeSprite uses its original matched source as a reuse control.
No ledger, memo, or attempt history was imported. Both other starters came from prepare.
An observer recorded diagnostic excerpts at entry to `core.worker.local.chat` without
changing requests or replies. The negative preflight used the BW2 wave command with
`--local-model missing` and returned “llama-server does not list model 'missing'” before dispatch.

## Measurements

| Project | Wave | Evaluated | Exact incl. reused | 6C turns | Retries | Output tokens | New stalls | Locked out | Reused |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| BW2 | 1 | 2 | 0 | 4 | 2 | 1,154 | 2 | 0 | 0 |
| BW2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| S.L.A.I. | 1 | 3 | 1 | 4 | 2 | 710 | 2 | 0 | 0 |
| S.L.A.I. | 2 | 3 | 1 | 0 | 0 | 0 | 0 | 2 | 1 |

Retries count turns after the first per function. Eight chat calls, no transport
retries or stopped waves. InitializeSprite matched in 6A and was the sole explicit
reuse. No new exact matches. BW2 returned 1 for both waves because neither closed
an object. S.L.A.I. returned 0 for both. All four open functions recorded nontransient
`exhausted_6c_scope` after two stalls, then spent zero tokens. Deterministic 6D still
ran on replay. No HeaderChangeRequest was emitted, so live staging was unobserved.

* Get2DRadius used 280 tokens and retained 74.42% (best file SHA-256 prefix
  `31f5518ede9d`). AllocateEntry used 218 and retained 58.44% (`4390786995d1`).
  Both file hashes matched across waves. AllocateEntry's second prompt carried
  the undefined `__unknown_continuation` diagnostic and the 58.44% best score.
* WinBody_004FB460 used 874 tokens. Its first prompt included C2676 and its second
  included C2197 from the attempted edit. SetSpriteTint used 492. Neither produced
  a scored best file. Wave 2 rechecked the starters and reported C2676 and undefined
  `mips32_r8` respectively. No second-wave chat calls were needed to carry those
  results forward.

Final run RAM was 63.9–77.3% over 645 samples at 150 ms intervals. The supervisor
sent CTRL_BREAK on completion or at 81%, below the unchanged 85% RamBrake threshold.
The server logged cleanup and no llama-server process remained. Earlier exploratory
runs are excluded. A 17,895-token prompt exceeded a 16,384-token context on the
larger slice. A separate host spike reached 89.5% between one-second checks and
triggered shutdown. The measured repeat used fresh state, smaller packets,
disabled memory mapping and faster sampling.

Both original projects and both measured copies audited with 0 errors and 0 warnings.
No pipeline defect was established. No production changes or new tests were needed.

## Mode C pilot

A separate fresh BW2 sibling used the same project inputs. Prepare the full Object unit
and copy its unit manifest to the full index. In the original workspace's prepared
Get2DRadius starter retain the declarations and replace the body with
`return member2 ? methods->invoke1(this) * member2->value : double();` in the copy.
This hand-authored variant tests the bridge independently of model quality. The float
literal variant matched exactly and was excluded from this fresh behavioral run.

```powershell
$q='D:\BW2\carbon85036c'
python dp.py prepare --project $q --unit Object --no-ghidra
# Install the packet and mode_c_jobs.json described here.
python dp.py wave --project $q --unit Get2DRadius --enable-mode-c
python dp.py audit --project $q
```

The job keyed by Get2DRadius used the project's white-merged.exe at 0x4fb970, 43 bytes,
x86_32, thiscall, msvc7.1 /O2, Object::Get2DRadius, symbol `?Get2DRadius@Object@@QAEMXZ`,
float return and seed 1. One 160-byte buffer at 0x71000000 held a pointer to 0x60000000
and a nullable pointer at +0x58 to 0x71000060. The region at 0x60000000 contained 572
zero bytes followed by little-endian 0x60100000, a thiscall stub named invoke with
arity 1 and float return.

`MODE_C_ACCEPTED` at 65.22% object similarity, 49 candidate bytes, 0 exact matches.
Zword 0.2.7 and dp-x86-interp covered 3/3 blocks, 48 development and 48 hidden vectors,
and killed the return-zero mutant (1/1). The command returned 1 because there were
no exact matches. Audit counted one Mode C record and zero object matches, 0 errors
and 0 warnings. The source was under `state/mode_c/` and its record in `state/mode_c.json`.
No `state/verdicts`, `state/best`, or `.work/wave/matched` directory existed.

## Regression checks

```powershell
python dp.py sizes
python dp.py doctor
python -m pytest -q tests/test_sizes_and_reqs.py tests/test_worker_local.py tests/test_orch_attempts.py tests/test_mode_c_wave.py tests/test_ui_and_audit.py
python -m pytest -q tests/test_dual_proving_ground.py -k test_no_module_decides
python dp.py audit --project D:\BW2\dp_workspace
python dp.py audit --project D:\PhangradeWork\ps2_slai
```

860 Python files, maximum 400 lines, none over. All five doctor checks passed.
157 tests passed plus one project-independence test (28 deselected).

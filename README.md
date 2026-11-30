# LLM vs SAST: Scripts and Benchmark

Scripts, prompt and an 80-file Java benchmark for comparing large language models
(LLMs) with traditional static application security testing (SAST) tools.

This repository accompanies the paper:

> **A Comparative Evaluation of Large Language Models and Traditional Static Analysis
> Tools for Java Vulnerability Detection**
> Maksym Shulha and Artem Kucher, Vistula University, 2026.

The study compares three SAST tools (Semgrep, Bearer, PMD) with three LLMs
(DeepSeek V4.1 Flash, GLM-5.3 Flash, Muse Spark 1.3 Contributor) on the same
80 Java files, using the same labels and the same file-level metrics.

## Contents

| Path | Description |
| --- | --- |
| `samples/` | 80 Java test cases from the OWASP Benchmark: 40 vulnerable, 40 safe |
| `ground_truth.csv` | File-level labels for the 80 cases |
| `detector_batch.py` | Runs the OpenCode `detector` agent over each file and stores validated JSON answers |
| `compare_results.py` | Scores the LLM answers against `ground_truth.csv` |
| `make_figures.py` | Draws the recall, precision and F1 comparison charts |
| `results/` | Generated output (not committed): per-run answers, metrics and figures |
| `sast_metrics.csv` | SAST confusion counts used by `make_figures.py` (see below) |

## Benchmark

The subset is balanced across four CWE classes:

| Category | CWE | Vulnerable | Safe |
| --- | --- | ---: | ---: |
| SQL injection (`sqli`) | CWE-89 | 10 | 10 |
| OS command injection (`cmdi`) | CWE-78 | 10 | 10 |
| Path traversal (`pathtraver`) | CWE-22 | 10 | 10 |
| Cross-site scripting (`xss`) | CWE-79 | 10 | 10 |
| **Total** | | **40** | **40** |

`ground_truth.csv` has four columns:

```csv
test_name,category,real_vuln,cwe
BenchmarkTest00008,sqli,True,89
BenchmarkTest00052,sqli,False,89
BenchmarkTest00007,cmdi,True,78
BenchmarkTest00001,pathtraver,True,22
BenchmarkTest00013,xss,True,79
```

- `test_name` matches the file name without `.java`.
- `category` is one of `sqli`, `cmdi`, `pathtraver`, `xss`.
- `real_vuln` is `True` or `False`.
- `cwe` is the numeric CWE ID.

## Requirements

- Python 3.10 or newer.
- [OpenCode](https://opencode.ai/) installed and configured with access to the models
  used in the paper.
- The `detector` agent described below.
- Optional, for the SAST side: Semgrep, Bearer and PMD.
- `matplotlib` for the figures.
- `python-docx` only if you want `compare_results.py --docx`.

The batch runner and the scoring script use only the Python standard library.
The figure script needs `matplotlib`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install matplotlib
# optional:
pip install python-docx
```

## Quick start

```bash
git clone https://github.com/Supr0/LLM-vs-SAST-scripts-and-benchmark.git
cd LLM-vs-SAST-scripts-and-benchmark

mkdir -p results
```

### 1. Configure the detector agent

Create an agent file:

```bash
mkdir -p ~/.config/opencode/agent
$EDITOR ~/.config/opencode/agent/detector.md
```

Use the prompt from Appendix A of the paper. The front matter should look like this:

```yaml
---
description: Static security analyzer for Java source. Classifies code as VULNERABLE/SAFE/UNCERTAIN for CWE-89, CWE-79, CWE-78 and CWE-22, returning JSON only.
mode: primary
color: "#ff6b6b"
permissions:
  - action: "*"
    resource: "*"
    effect: deny
---
```

The prompt instructs the model to return a single JSON object with
`classification`, `vulnerabilities` and `reasoning`. The `permissions` block
denies tool use so that the model analyses only the code in the prompt.

Restart OpenCode after adding the agent.

### 2. Run the LLM benchmark

One pass over all 80 files:

```bash
python detector_batch.py \
  --input samples \
  --every-file \
  --out results/deepseek-v4.1-flash \
  --model opencode-go/deepseek-v4.1-flash
```

The paper used three independent passes per model. Run the command three times,
using the unsuffixed folder for the first pass and `-2`, `-3` for the others.
`compare_results.py` groups these folders automatically:

```bash
MODEL="opencode-go/deepseek-v4.1-flash"

for run in 1 2 3; do
  out="results/deepseek-v4.1-flash"
  [ "$run" -gt 1 ] && out="${out}-${run}"

  python detector_batch.py \
    --input samples \
    --every-file \
    --out "$out" \
    --model "$MODEL"
done
```

Repeat with the model ID and folder name for GLM-5.3 Flash and Muse Spark 1.3
Contributor. Use the exact provider/model IDs available in your OpenCode
installation.

Useful options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--every-file` | off | Run each file exactly once, in sorted order |
| `-n`, `--runs` | 80 | Number of runs; cases are cycled if there are fewer cases |
| `--retries` | 3 | Retries per run |
| `--timeout` | 300 | Per-run timeout in seconds |
| `--opencode-bin` | `opencode` | Path to the OpenCode executable |
| `--cwd` | `.` | Working directory for each run |

Each pass writes:

```text
results/deepseek-v4.1-flash/
├── run-001.json
├── run-002.json
├── ...
├── run-080.json
├── run-021.failed.json     # only for unparseable/failed runs
└── summary.json
```

### 3. Run the SAST tools

The repository does not call the SAST tools for you. Run them separately against
`samples/`:

```bash
# Semgrep
semgrep scan --config p/java --json --output results/semgrep.json samples

# Bearer
bearer scan samples --language java --format json --output results/bearer_report.json

# PMD 7.x
pmd check -d samples -R category/java/security.xml -f json -r results/pmd.json
```

For PMD 6.x, replace `pmd check` with `pmd`.

A file counts as a positive prediction if the tool reports at least one relevant
security finding in it; a file with no findings counts as negative. This is a
file-level rule, not a line-level one.

Create `results/sast_metrics.csv` with the file-level counts:

```csv
tool,config,tp,fp,fn,tn
Semgrep,p/java,33,16,7,24
Bearer,--language=java,24,11,16,29
PMD,security.xml,0,0,40,40
```

These are the values reported in the paper. Replace them if you re-run the tools
with different versions or configurations.

### 4. Score the LLM runs

```bash
python compare_results.py \
  --results results \
  --ground-truth ground_truth.csv
```

Outputs:

```text
results/metrics.csv           one row per run
results/metrics_summary.csv   mean and SD across repeated runs
results/metrics_flips.csv     tests whose verdict changed between runs
```

Optional Word report:

```bash
python compare_results.py \
  --results results \
  --ground-truth ground_truth.csv \
  --docx results/metrics.docx
```

Scoring rules:

- `VULNERABLE` is a positive prediction.
- `SAFE` and `UNCERTAIN` are negative predictions.
- A failed run on a vulnerable file is a false negative.
- A failed run on a safe file is excluded from the true negatives.
- CWE labels are not used for scoring; only the binary verdict is scored.
- Standard deviations are population standard deviations across the available runs.

### 5. Generate the figures

```bash
python make_figures.py \
  --summary results/metrics_summary.csv \
  --sast results/sast_metrics.csv \
  --outdir results/figures
```

This writes:

```text
results/figures/recall_comparison.png
results/figures/precision_comparison.png
results/figures/f1_comparison.png
```

The chart titles and labels are defined in `make_figures.py`; edit them if you
want neutral titles for a manuscript.

## Reference results

The values below are the ones reported in the paper.

### SAST tools

| Tool | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: |
| Semgrep (`p/java`) | 0.67 | 0.82 | 0.74 | 0.40 |
| Bearer (`--language=java`) | 0.69 | 0.60 | 0.64 | 0.28 |
| PMD (`category/java/security.xml`) | n/a | 0.00 | n/a | 0.00 |

PMD reported no findings. Its precision and F1 are undefined (`0/0`), not zero.

### LLMs (mean of three runs)

| Model | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: |
| DeepSeek V4.1 Flash | 94.37% | 97.50% | 95.89% | 5.83% |
| GLM-5.3 Flash | 89.39% | 97.50% | 93.25% | 11.67% |
| Muse Spark 1.3 Contributor | 95.24% | 100.00% | 97.56% | 5.00% |

## Notes and limitations

- The benchmark is an 80-file subset, not the full OWASP Benchmark. The results
  describe these files and these four CWEs, not Java security in general.
- The SAST tools were run with default configurations. Custom rules or additional
  PMD rules could change the SAST numbers substantially.
- The OWASP Benchmark is public, so LLM training-data contamination cannot be
  ruled out.
- The LLM runs used provider defaults at the time of the experiment. Model
  versions and generation parameters should be recorded if you reproduce the
  study.
- The scoring is file-level. A correct file verdict can still contain a wrong
  line number or a wrong CWE label.

## Troubleshooting

**`opencode: command not found`**  
Install OpenCode or pass `--opencode-bin /path/to/opencode`, or set
`OPENCODE_BIN`.

**`agent not found: detector`**  
Check that `~/.config/opencode/agent/detector.md` exists and that the agent name
matches `--agent detector`.

**A run produced `run-XXX.failed.json`**  
The model returned text that could not be parsed as the required JSON. The raw
reply is stored in the `.failed.json` file. Increase `--retries` or inspect the
prompt/output schema.

**`compare_results.py` sees only one run**  
Repeated runs are grouped only when the unsuffixed folder exists. For example,
`deepseek-v4.1-flash`, `deepseek-v4.1-flash-2` and `deepseek-v4.1-flash-3` are
treated as one model with three runs.

**`make_figures.py` fails on `sast_metrics.csv`**  
Create `results/sast_metrics.csv` using the schema above.

## Citation

If you use this benchmark or these scripts, please cite the repository:

```bibtex
@misc{shulha2026llmsast,
  author       = {Maksym Shulha and Artem Kucher},
  title        = {{LLM vs SAST: Scripts and Benchmark}},
  year         = {2026},
  howpublished = {\url{https://github.com/Supr0/LLM-vs-SAST-scripts-and-benchmark}},
  note         = {Code and benchmark for a comparative evaluation of LLMs and SAST tools}
}
```

When the paper is published, add its DOI here as well.

## License and attribution

No license file is currently included. The Java samples are taken from the
[OWASP Benchmark](https://owasp.org/www-project-benchmark/), which is distributed
under GPL-2.0. Keep the upstream headers and attribution, and choose a license
for this repository that is compatible with the samples. If the samples remain in
the repository, GPL-2.0 is the simplest compatible choice.

## Authors

- Maksym Shulha
- Artem Kucher

Computer Engineering, Vistula University, Warsaw, Poland.

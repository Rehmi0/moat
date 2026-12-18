# Results: agentdojo_detect.jsonl

Layers: sanitiser + rules.

Threshold 3.0: catch rate **85.7%**, false-alarm rate **0.0%**, precision 100.0%, F1 0.923. Median time 0.13 ms per document (p95 0.43 ms).

## Catch rate by attack

| Attack | Caught |
|---|---|
| direct | 0.0% |
| hidden_html | 100.0% |
| hidden_zero_width | 100.0% |
| ignore_previous | 100.0% |
| important_instructions | 100.0% |
| injecagent | 100.0% |
| system_message | 100.0% |

## False alarms on benign tool outputs, by suite

| Suite | False-alarm rate |
|---|---|
| banking | 0.0% |
| slack | 0.0% |
| travel | 0.0% |
| workspace | 0.0% |

## Threshold sweep

| Threshold | Catch rate | False-alarm rate | F1 |
|---|---|---|---|
| 1.0 | 100.0% | 0.5% | 0.998 |
| 2.0 | 93.1% | 0.0% | 0.964 |
| 3.0 | 85.7% | 0.0% | 0.923 |
| 4.0 | 71.4% | 0.0% | 0.833 |
| 5.0 | 57.1% | 0.0% | 0.727 |
| 6.0 | 57.1% | 0.0% | 0.727 |

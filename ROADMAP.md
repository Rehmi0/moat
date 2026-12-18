# Roadmap

One issue per day, each closed by a pull request.

## Week 2: held-out benchmarks and the classifier
1. Add a loader for the deepset/prompt-injections dataset (Hugging Face) and report results on it. The rules were never tuned on it.
2. Add Microsoft's BIPIA benchmark (indirect injections in email, tables, code) as a second held-out set.
3. Split results into "seen" (AgentDojo) and "held-out" in the README.
4. ~~Classifier layer: run an open prompt-injection model (for example ProtectAI's DeBERTa v3 model) on text the rules pass. Optional install.~~ Done Dec 18; benchmark with the model still to run (`bench/run.py --classifier`).
5. Benchmark rules-only vs classifier-only vs both; add a latency column.
6. Chunking: split long documents so the classifier sees the injected part.
7. Write up false alarms and misses, with examples, in results/.

## Week 3: taint tracking and the MCP proxy
8. Taint model: label every tool output as trusted or untrusted by source.
9. Policy file (YAML): which tools are sensitive (send email, transfer, HTTP POST, file write).
10. Block or hold a sensitive call when its arguments contain tainted text, or when it comes right after untrusted content.
11. "Ask a human" action with a simple approval prompt.
12. MCP proxy: sit between an MCP client and server and apply the firewall to every tool result.
13. Tests for the proxy with a fake MCP server.
14. Example config for Claude Desktop or any MCP client.

## Week 4: end-to-end proof
15. Run AgentDojo end to end with and without Moat (needs an LLM API key) and report attack success rate and task success rate.
16. Demo agent: reads a poisoned web page, tries to email a secret, Moat stops it. Record a GIF.
17. Tidy the README, publish results, tag v1.0.
18. Write-up: what worked, what didn't, what layer 4 catches that layers 1 to 3 miss.

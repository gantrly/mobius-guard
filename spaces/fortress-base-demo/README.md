---
title: Fortress-Base
emoji: 🏯
colorFrom: yellow
colorTo: gray
thumbnail: https://huggingface.co/spaces/gantrly/fortress-base/resolve/main/thumbnail.png
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
models:
  - gantrly/fortress-base
  - gantrly/fortress-xs
tags:
  - prompt-injection
  - indirect-prompt-injection
  - llm-security
  - guardrails
  - onnxruntime-web
  - in-browser
short_description: Prompt-injection classifier for documents, in your browser
---

# Fortress-Base demo

Paste a prompt, or a document, email or tool output, and see both of
[Fortress-Base](https://huggingface.co/gantrly/fortress-base)'s scores:
- **attack:** prompt injection or a jailbreak;
- **harmful:** a request for harmful content.

Tell it whether the text is a user's message or a document: Fortress-Base reads each text with
its role and judges a document against a threshold set on harmless documents, as
[Mobius Guard](https://github.com/gantrly/mobius-guard) does. On held-out data it catches
70.5% of injections placed inside documents and 68.5% of those in emails, at 1% false
positives. Those are the PyTorch model's numbers; through the INT8 file, as Mobius Guard runs
it on a CPU, they are 3–8 points lower ([#59](https://github.com/gantrly/mobius-guard/issues/59#issuecomment-7698346153)).

It runs the 308 MB INT8 ONNX model **in your browser**, with onnxruntime-web: your text never
leaves the page. It is the file Mobius Guard pins, downloaded once and cached. You can switch
to the smaller [Fortress-XS](https://huggingface.co/gantrly/fortress-xs) (81 MB) on the same
page.

This Space serves the same page as
[gantrly/fortress-xs](https://huggingface.co/spaces/gantrly/fortress-xs), opening with
Fortress-Base. Inputs longer than 512 tokens are cut, as in the model.

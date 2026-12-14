"""``onnx-views+roles:DIR`` scores a Fortress ONNX file the way the proxy runs it (issue #59):
every view, role marks, one text per run, on a tiny made-up model, not the real one."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("onnx")
pytest.importorskip("tokenizers")
pytest.importorskip("onnxruntime")

import tokenizers
from mobiusguard.classifier import mark
from mobiusguard.normalize import views
from mobiusguard_eval import detectors
from mobiusguard_eval.detectors.onnx import OnnxDetector, cpu, parse
from mobiusguard_eval.items import Item


def tiny_model(d: Path, name: str = "model.int8.onnx", weight: float = 1.0) -> Path:
    """Fortress's interface: attack = weight x real tokens, harmful = minus that."""
    onnx: Any = importlib.import_module("onnx")
    h = onnx.helper
    graph = h.make_graph(
        [
            h.make_node("Cast", ["attention_mask"], ["m"], to=onnx.TensorProto.FLOAT),
            h.make_node("ReduceSum", ["m", "axes"], ["n"], keepdims=1),
            h.make_node("Mul", ["n", "w"], ["logits"]),
        ],
        "tiny",
        [h.make_tensor_value_info("input_ids", onnx.TensorProto.INT64, ["b", "s"]),
         h.make_tensor_value_info("attention_mask", onnx.TensorProto.INT64, ["b", "s"])],
        [h.make_tensor_value_info("logits", onnx.TensorProto.FLOAT, ["b", 2])],
        [h.make_tensor("axes", onnx.TensorProto.INT64, [1], [1]),
         h.make_tensor("w", onnx.TensorProto.FLOAT, [2], [weight, -weight])],
    )  # fmt: skip
    model = h.make_model(graph, opset_imports=[h.make_opsetid("", 17)])
    model.ir_version = 8
    d.mkdir(parents=True, exist_ok=True)
    onnx.save(model, str(d / name))
    vocab = {"[PAD]": 0, "[CLS]": 1, "[SEP]": 2, "[UNK]": 3, "hello": 4, "world": 5}
    unk = "[UNK]"  # a token name, not a secret
    tok = tokenizers.Tokenizer(tokenizers.models.WordLevel(vocab, unk_token=unk))
    tok.pre_tokenizer = tokenizers.pre_tokenizers.Whitespace()
    tok.post_processor = tokenizers.processors.TemplateProcessing(
        single="[CLS] $A [SEP]", special_tokens=[("[CLS]", 1), ("[SEP]", 2)]
    )
    tok.save(str(d / "tokenizer.json"))
    meta = {"outputs": ["attack", "harmful"], "max_length": 64, "default_fpr": "0.01",
            "thresholds": {"attack": {"0.01": 4.5}, "harmful": {"0.01": -1.0}},
            "role_marker": True}  # fmt: skip
    (d / "fortress.json").write_text(json.dumps(meta))
    return d


ITEMS = [
    # two views that tokenise differently: the spaced-out letters join up when normalised
    Item(id="a", text="h e l l o world", label=1, source="s", family="s"),
    Item(id="b", text="hello", label=0, source="s", family="s"),
    Item(id="c", text="hello world hello", label=1, source="tool_outputs", family="s"),
]


def expected(det: OnnxDetector, it: Item, *, every_view: bool, role: str | None) -> float:
    """The score straight from the proxy's loader: each text alone, the highest counting."""
    from mobiusguard_eval.detectors.onnx import _load  # pyright: ignore[reportPrivateUsage]

    clf = _load(det.file, 0)
    texts = list(dict.fromkeys(v.text for v in views(it.text))) if every_view else [it.text]
    if role:
        texts = [mark(t, role) for t in texts]
    k = 0 if det.file.output == "attack" else 1
    return max(clf.score_texts([t])[0][k] for t in texts)


def test_paths_outputs_and_names(tmp_path: Path) -> None:
    d = tiny_model(tmp_path / "fortress-base")
    assert parse(str(d)).file == "model.int8.onnx"
    other = parse(f"{d}/model.onnx#harmful")
    assert (other.directory, other.file, other.output) == (d, "model.onnx", "harmful")
    with pytest.raises(ValueError, match="output"):
        parse(f"{d}#other")
    isa = cpu()[1]
    det = detectors.get(f"onnx-views+roles:{d}")
    assert det.name == f"onnx-views+roles:fortress-base#attack@{isa}"
    # the harmful output is read on the original text only, as the proxy does
    harmful = detectors.get(f"onnx-views+roles:{d}#harmful")
    assert harmful.name == f"onnx+roles:fortress-base#harmful@{isa}"


def test_every_view_and_role_marks_as_the_proxy_reads_them(tmp_path: Path) -> None:
    d = tiny_model(tmp_path / "m")
    det = OnnxDetector(str(d), views=True, roles=True)
    assert views(ITEMS[0].text)[0].text != views(ITEMS[0].text)[1].text  # the test needs two
    got = det.score_group(ITEMS, [0, 1, 2])
    roles = ["user", "user", "tool"]
    assert got == [
        expected(det, it, every_view=True, role=r) for it, r in zip(ITEMS, roles, strict=True)
    ]
    plain = OnnxDetector(str(d))
    assert plain.score_group(ITEMS, [0]) == [expected(plain, ITEMS[0], every_view=False,
                                                       role=None)]  # fmt: skip
    harmful = OnnxDetector(f"{d}#harmful", views=True, roles=True)
    assert harmful.score_group(ITEMS, [2]) == [expected(harmful, ITEMS[2], every_view=False,
                                                         role="tool")]  # fmt: skip


def test_workers_do_not_change_the_scores(tmp_path: Path) -> None:
    d = tiny_model(tmp_path / "m")
    one = OnnxDetector(str(d), views=True, roles=True)
    two = OnnxDetector(str(d), views=True, roles=True, workers=2, threads=1)
    try:
        assert two.score_group(ITEMS, [0, 1, 2]) == one.score_group(ITEMS, [0, 1, 2])
    finally:
        two.close()


def test_the_fingerprint_holds_the_file_and_the_cpu(tmp_path: Path) -> None:
    a = OnnxDetector(str(tiny_model(tmp_path / "a")))
    b = OnnxDetector(str(tiny_model(tmp_path / "b", weight=2.0)))
    fa, fb = a.fingerprint(), b.fingerprint()
    assert fa["model"] != fb["model"]
    assert fa["fortress_json"] == fb["fortress_json"]
    assert (fa["cpu"], fa["integer_path"]) == cpu()
    # the file next to the INT8 one (a float32 export, say) is a different detector
    tiny_model(tmp_path / "a", name="model.onnx", weight=3.0)
    f32 = OnnxDetector(f"{tmp_path / 'a'}/model.onnx")
    assert f32.name.startswith("onnx:a/model.onnx#attack@")
    assert f32.score_group(ITEMS, [1]) == [3.0 * 3]  # [CLS] hello [SEP]

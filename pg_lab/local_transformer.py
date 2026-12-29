"""Optional CPU frozen BERT encoder. No downloads, no remote/custom code, no pickle."""
from __future__ import annotations
import hashlib
import os
import re
from pathlib import Path

ALLOWED={"config.json","tokenizer.json","tokenizer_config.json","special_tokens_map.json","vocab.txt","model.safetensors"}
REQUIRED={"config.json","model.safetensors"}


def snapshot_digest(directory):
    p=Path(directory)
    if not p.is_dir() or p.is_symlink():
        raise ValueError("Use an ordinary local model directory")
    files=list(p.iterdir())
    names={f.name for f in files}
    if not REQUIRED<=names or not names<=ALLOWED or not ({"tokenizer.json","vocab.txt"} & names):
        raise ValueError("Unexpected snapshot files (single safetensors BERT only)")
    digest=hashlib.sha256()
    for f in sorted(files):
        if f.is_symlink() or not f.is_file() or f.stat().st_size>1_000_000_000:
            raise ValueError("Invalid snapshot file")
        h=hashlib.sha256()
        with f.open("rb") as stream:
            for chunk in iter(lambda:stream.read(65536),b""):
                h.update(chunk)
        digest.update((f.name+"\0"+h.hexdigest()+"\n").encode())
    return digest.hexdigest()


def local_encoder(directory, expected):
    if not re.fullmatch("[0-9a-f]{64}",expected) or snapshot_digest(directory)!=expected:
        raise ValueError("Unapproved local model digest")
    os.environ["HF_HUB_OFFLINE"]="1"
    os.environ["TRANSFORMERS_OFFLINE"]="1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"]="1"
    try:
        import torch
        from transformers import BertModel, BertTokenizerFast
    except ImportError as exc:
        raise RuntimeError("Optional CPU torch/transformers dependencies are unavailable") from exc
    import numpy as np
    torch.manual_seed(42)
    torch.set_num_threads(1)
    path=str(Path(directory).resolve())
    tokenizer=BertTokenizerFast.from_pretrained(path,local_files_only=True)
    model=BertModel.from_pretrained(path,local_files_only=True,use_safetensors=True).cpu().eval()
    def encode(texts):
        if not texts:
            raise ValueError("Empty encoder batch")
        outputs=[]
        with torch.inference_mode():
            for i in range(0,len(texts),8):
                batch=tokenizer(texts[i:i+8],padding=True,truncation=True,max_length=128,return_tensors="pt")
                x=model(**batch).last_hidden_state
                mask=batch["attention_mask"].unsqueeze(-1)
                pooled=(x*mask).sum(1)/mask.sum(1).clamp(min=1)
                outputs.append(pooled.numpy())
        a=np.concatenate(outputs)
        if not np.isfinite(a).all():
            raise ValueError("Nonfinite encoder output")
        return a
    return encode

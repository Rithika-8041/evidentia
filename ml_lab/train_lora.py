"""Fine-tune a small chat model with LoRA on exported investigation data.

    pip install -r ml_lab/requirements.txt
    python ml_lab/train_lora.py --model Qwen/Qwen2.5-0.5B-Instruct --data ml_lab/data --out ml_lab/adapter

Then set in backend/.env:
    EVIDENTIA_LLM_PROVIDER=transformers
    EVIDENTIA_LLM_MODEL=Qwen/Qwen2.5-0.5B-Instruct
    EVIDENTIA_LLM_ADAPTER_PATH=/absolute/path/to/ml_lab/adapter

The application still verifies every answer against the evidence, fine-tuned or not.
"""
import argparse
import json
import math
import random
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer


def encode(tokenizer, messages, max_length):
    """Token IDs plus labels in which only the answer counts towards the loss."""
    if tokenizer.chat_template:
        prompt = tokenizer.apply_chat_template(messages[:-1], tokenize=False, add_generation_prompt=True)
    else:
        prompt = f"{messages[0]['content']}\n\n{messages[1]['content']}\n\nJSON:"
    head = tokenizer(prompt, add_special_tokens=False)["input_ids"]
    tail = tokenizer(messages[-1]["content"] + (tokenizer.eos_token or ""), add_special_tokens=False)["input_ids"]
    if len(head) + len(tail) > max_length:
        return None  # a truncated answer would teach the model to stop halfway through its JSON
    return torch.tensor([head + tail]), torch.tensor([[-100] * len(head) + tail])


def load(tokenizer, path, max_length):
    rows = [json.loads(line)["messages"] for line in path.read_text().splitlines()]
    items = [x for x in (encode(tokenizer, m, max_length) for m in rows) if x]
    print(f"{path.name}: {len(items)} of {len(rows)} examples fit into {max_length} tokens")
    if not items:
        raise SystemExit("Nothing to train on. Raise --max-length.")
    return items


@torch.no_grad()
def loss_on(model, items, device):
    model.eval()
    total = sum(model(input_ids=x.to(device), labels=y.to(device)).loss.item() for x, y in items)
    model.train()
    return total / len(items)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True)
    p.add_argument("--data", default="ml_lab/data")
    p.add_argument("--out", default="ml_lab/adapter")
    p.add_argument("--epochs", type=int, default=1)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--rank", type=int, default=8)
    p.add_argument("--accumulate", type=int, default=8)
    p.add_argument("--max-length", type=int, default=3072)
    a = p.parse_args()
    random.seed(7)
    torch.manual_seed(7)
    device = "cuda" if torch.cuda.is_available() else "mps" if torch.backends.mps.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(a.model)
    model = get_peft_model(AutoModelForCausalLM.from_pretrained(a.model),
                           LoraConfig(r=a.rank, lora_alpha=2 * a.rank, lora_dropout=0.05, target_modules="all-linear", task_type="CAUSAL_LM")).to(device)
    model.print_trainable_parameters()
    train, validation = (load(tokenizer, Path(a.data) / f"{s}.jsonl", a.max_length) for s in ("train", "validation"))
    print(f"validation loss before training: {loss_on(model, validation, device):.4f}")
    optimiser = torch.optim.AdamW((x for x in model.parameters() if x.requires_grad), lr=a.lr)
    for epoch in range(a.epochs):
        random.shuffle(train)
        for step, (x, y) in enumerate(train, 1):
            loss = model(input_ids=x.to(device), labels=y.to(device)).loss / a.accumulate
            if not math.isfinite(loss.item()):
                raise SystemExit("The loss is no longer finite. Lower --lr.")
            loss.backward()
            if step % a.accumulate == 0 or step == len(train):
                optimiser.step()
                optimiser.zero_grad()
        print(f"epoch {epoch + 1}: validation loss {loss_on(model, validation, device):.4f}")
    model.save_pretrained(a.out)
    print(f"adapter saved to {a.out}")


if __name__ == "__main__":
    main()

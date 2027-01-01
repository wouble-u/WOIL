"""Digiphysical core by W — woubleu.

Ambient Intelligence captures physical effort, Unified Intelligence
synthesizes intent, Verifiable Intelligence seals each record into a
SHA-256 proof chain.

(c) 2026 W — woubleu. All rights reserved.
"""

import hashlib
import json
import time


class DigiphysicalCore:
    def __init__(self, actor_id="woubleu"):
        self.actor_id = actor_id
        self.ledger = []
        self.previous_hash = "0" * 64

    # 1. AMBIENT INTELLIGENCE: physical effort and resource measurement
    def capture_physical_effort(self, raw_input: str, duration_ms: float):
        char_count = len(raw_input)
        effort_units = round((char_count * 1.25) + (duration_ms * 0.002), 4)
        resource_cost = round(char_count * 0.00015, 6)
        return {
            "characters": char_count,
            "duration_ms": duration_ms,
            "human_effort_units": effort_units,
            "physical_resource_cost": resource_cost,
        }

    # 2. UNIFIED INTELLIGENCE: human intent unified with physical effort
    def synthesize_intent(self, intent_uri: str, raw_input: str, duration_ms: float):
        ambient_data = self.capture_physical_effort(raw_input, duration_ms)
        payload = {
            "actor": self.actor_id,
            "intent": intent_uri,
            "timestamp": time.time(),
            "ambient_metrics": ambient_data,
            "output_digest": hashlib.sha256(raw_input.encode()).hexdigest(),
        }
        return payload

    # 3. VERIFIABLE INTELLIGENCE: cryptographic sealing and chain record
    def commit_verifiable_proof(self, intent_uri: str, raw_input: str, duration_ms: float):
        synthesized = self.synthesize_intent(intent_uri, raw_input, duration_ms)
        block_content = json.dumps(synthesized, sort_keys=True) + self.previous_hash
        proof_hash = hashlib.sha256(block_content.encode()).hexdigest()
        record = {
            "index": len(self.ledger) + 1,
            "proof_hash": proof_hash,
            "previous_hash": self.previous_hash,
            "data": synthesized,
        }
        self.previous_hash = proof_hash
        self.ledger.append(record)
        return record

    def verify_chain(self):
        previous = "0" * 64
        for record in self.ledger:
            if record["previous_hash"] != previous:
                return False
            block_content = json.dumps(record["data"], sort_keys=True) + previous
            if hashlib.sha256(block_content.encode()).hexdigest() != record["proof_hash"]:
                return False
            previous = record["proof_hash"]
        return True


if __name__ == "__main__":
    core = DigiphysicalCore()
    proof = core.commit_verifiable_proof(
        "wbl://digiphysical/init",
        "Digiphysical ilk fiziksel efor ve niyet kaydi",
        0,
    )
    print(json.dumps(proof, indent=2))
    print("chain verified:", core.verify_chain())

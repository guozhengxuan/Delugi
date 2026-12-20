"""Moonshot proposal limits shared by the planner and local/remote runners."""
from compact_campaign import integer

DEFAULT_BLOCK_BYTES = 1024**2
DEFAULT_WIRE_BYTES = 4 * 1024**2
REQUEST_IDENTITY_BYTES = 52
BINCODE_LENGTH_BYTES = 8


def resolve(nodes, useful_bytes, options, wire, transport):
    """Return the effective proposal budget and validated transport overrides."""
    integer(wire, 64 * 1024, 8 * 1024**2, "Moonshot max_wire_bytes")
    # Fallback is the largest proposal. Allow up to n signers in the lock QC
    # and in each of up to n timeout messages, including forwarded certificates.
    reserve = 252 + 212 * nodes + 76 * nodes**2
    item = useful_bytes + REQUEST_IDENTITY_BYTES + BINCODE_LENGTH_BYTES
    if "max_block_txs" in options:
        if "max_block_bytes" in options:
            raise ValueError("select only one of max_block_bytes and max_block_txs")
        count = integer(options["max_block_txs"], 1, 1_000_000, "Moonshot max_block_txs")
        budget = {"max_transactions": count, "unit": "transactions per proposed block"}
        required = count * item
    else:
        required = integer(options.get("max_block_bytes", DEFAULT_BLOCK_BYTES),
                           item, 8 * 1024**2, "Moonshot max_block_bytes")
        budget = {"max_block_bytes": required, "unit": "serialized transaction entries",
                  "bytes_per_transaction": item, "max_transactions": required // item,
                  "fallback_overhead_bytes": reserve}
    if required + reserve > wire:
        raise ValueError(f"Moonshot proposal plus fallback certificates needs "
                         f"{required + reserve} bytes, exceeding max_wire_bytes={wire}")

    # shared_network validates the largest signed frame at bind time. Keep
    # explicit limits intact. Increase only the implicit aggregate as needed.
    transport = dict(transport)
    frame = wire + 85 + 4  # authenticated header and outer length prefix
    outstanding = frame * (nodes - 1)
    if outstanding > 128 * 1024**2:
        transport.setdefault("max_outstanding_bytes", outstanding)
    for key, minimum, default in (
        ("max_outstanding_bytes", outstanding, 128 * 1024**2),
        ("max_inflight_bytes", frame, 8 * 1024**2),
        ("max_read_buffer_bytes", frame - 4, 32 * 1024**2),
        ("max_inbox_bytes", wire, 32 * 1024**2),
    ):
        if transport.get(key, default) < minimum:
            raise ValueError(f"Moonshot transport.{key} must be at least {minimum} bytes")
    return budget, transport


def native_limit(budget):
    """Only the requested limit is enforced. The derived count is informational."""
    if "max_block_bytes" in budget:
        return {"max_block_bytes": budget["max_block_bytes"]}
    return {"max_block_txs": budget["max_transactions"]}

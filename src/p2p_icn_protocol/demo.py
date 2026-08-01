from __future__ import annotations

from .protocol import (
    FlowState,
    build_ack,
    build_discovery,
    build_request,
    build_response,
)


def main() -> None:
    flow = FlowState()
    request = build_request("ndn/local/sensor", seq=1, interest="telemetry/latest")
    flow_id = request.payload["flow_id"]
    packets = [
        build_discovery("ndn/local/sensor"),
        request,
        build_response(
            "ndn/local/sensor", seq=1, data="temperature=24.1", flow_id=flow_id
        ),
        build_ack("ndn/local/sensor", seq=1, flow_id=flow_id),
    ]
    for packet in packets:
        flow.observe(packet)
        print(packet.encode_levis().hex())
    print(f"flow_completed={flow.completed}")


if __name__ == "__main__":
    main()

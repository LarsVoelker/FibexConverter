#!/usr/bin/python
"""FlexRay FIBEX → FLYNC export tests.

The full-text round trip of examples/FlexRay_example.xml is covered by
test_fibex_flync_full_text_roundtrip.py. These tests check the generated FLYNC
cluster itself and make sure the exporter does not silently drop FlexRay objects:
it catches FLYNC validation errors and only prints a warning, so an API change in
FLYNC would otherwise go unnoticed.
"""

from pathlib import Path

import pytest
from flync.model.flync_4_bus import FlexRayChannelName, FlexRayCluster, FlexRayFrameChannel
from flync.model.flync_4_ecu import FlexRayFrameRef, FlexRayInterface
from flync.model.flync_model import FLYNCModel

from configuration_to_flync import SimpleConfigurationFactory as FlyncFactory
from fibex_parser import FibexParser

FLEXRAY_EXAMPLE = Path(__file__).parent.parent / "examples" / "FlexRay_example.xml"


def _export(tmp_path: Path) -> FlyncFactory:
    factory = FlyncFactory()
    FibexParser(plugin_file=None, ecu_name_replacement=None).parse_file(factory, str(FLEXRAY_EXAMPLE), verbose=False)
    factory.parsing_done()
    factory.create_flync_model()
    ws_dir = tmp_path / "flync"
    ws_dir.mkdir()
    factory.save_flync_model(str(ws_dir.resolve()))
    return factory


def _clusters(factory: FlyncFactory) -> list[FlexRayCluster]:
    model: FLYNCModel = factory._SimpleConfigurationFactory__flync_model  # type: ignore[attr-defined]
    channels = model.communication.channels if model.communication is not None else None
    assert channels is not None and channels.flexray_clusters is not None, "no FlexRay clusters in FLYNC model"
    return list(channels.flexray_clusters)


def test_flexray_export_prints_no_warnings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _export(tmp_path)
    out = capsys.readouterr().out
    assert "Could not create" not in out, out


def test_flexray_cluster_contents(tmp_path: Path) -> None:
    clusters = _clusters(_export(tmp_path))
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster.channels == [FlexRayChannelName.A, FlexRayChannelName.B]

    frames = {f.name: f for f in cluster.frames}
    assert set(frames) == {"WheelSpeeds", "ChassisInfo"}

    # Sent on both channels with identical timing -> merged into one AB timing
    (ws_timing,) = frames["WheelSpeeds"].timings
    assert (ws_timing.slot_id, ws_timing.base_cycle, ws_timing.cycle_repetition) == (5, 0, 1)
    assert ws_timing.channel == FlexRayFrameChannel.AB
    assert [p.pdu_ref for p in frames["WheelSpeeds"].packed_pdus] == ["PDU_WheelSpeeds"]

    # Two placements of the same frame (slot 10 and slot 20), both on channel A only
    ci_timings = [(t.slot_id, t.base_cycle, t.cycle_repetition, t.channel) for t in frames["ChassisInfo"].timings]
    assert ci_timings == [(10, 1, 4, FlexRayFrameChannel.A), (20, 3, 4, FlexRayFrameChannel.A)]


def _flexray_interfaces(factory: FlyncFactory) -> dict[str, FlexRayInterface]:
    model: FLYNCModel = factory._SimpleConfigurationFactory__flync_model  # type: ignore[attr-defined]
    return {ecu.name: iface for ecu in model.ecus for ctrl in ecu.controllers for iface in ctrl.flexray_interfaces or []}


def test_flexray_interfaces_reference_placements(tmp_path: Path) -> None:
    """A FlexRayFrameRef names one schedule placement, so a node references only the timings it uses (not all timings of a frame)."""
    ifaces = _flexray_interfaces(_export(tmp_path))
    assert set(ifaces) == {"ECU_Chassis", "ECU_Gateway"}

    def keys(refs: list[FlexRayFrameRef]) -> list[tuple[int, int, int, FlexRayFrameChannel]]:
        return sorted(ref.key for ref in refs)

    assert keys(ifaces["ECU_Chassis"].sender_frames) == [
        (5, 0, 1, FlexRayFrameChannel.AB),
        (10, 1, 4, FlexRayFrameChannel.A),
        (20, 3, 4, FlexRayFrameChannel.A),
    ]
    assert ifaces["ECU_Chassis"].receiver_frames == []
    # The gateway receives ChassisInfo in slot 10 only, not its second placement in slot 20
    assert keys(ifaces["ECU_Gateway"].receiver_frames) == [
        (5, 0, 1, FlexRayFrameChannel.AB),
        (10, 1, 4, FlexRayFrameChannel.A),
    ]
    assert ifaces["ECU_Gateway"].sender_frames == []

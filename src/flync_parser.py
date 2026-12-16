#!/usr/bin/python

# Automotive configuration file scripts
# Copyright (C) 2015-2026  Dr. Lars Voelker
# Copyright (C) 2020-2026  Dr. Lars Voelker, Technica Engineering GmbH

# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

import json
import os
from typing import Any, cast

from flync.model.flync_4_bus import FlexRayPlacementKey
from flync.model.flync_4_ecu.sockets import IPv4AddressEndpoint
from flync.model.flync_4_signal.pdu import MultiplexedPDU
from flync.model.flync_4_signal.pdu_deployment import PDUReceiver, PDUSender
from flync.model.flync_4_signal.signal import SignalDataType
from flync.model.flync_4_signal.value_encoding import TextTable
from flync.model.flync_4_someip import (
    SOMEIPEvent,
    SOMEIPField,
    SOMEIPRequestResponseMethod,
    SOMEIPServiceConsumer,
    SOMEIPServiceProvider,
)
from flync.sdk.workspace.flync_workspace import FLYNCWorkspace

from configuration_base_classes import (
    BaseAbstractPDU,
    BaseConfigurationFactory,
    BaseController,
    BaseECU,
    BaseEthernetPDUInstance,
    BaseFrame,
    BaseFrameTriggering,
    BaseInterface,
    BaseMultiplexPDU,
    BaseMultiplexPDUSegmentPosition,
    BasePDU,
    BasePDUInstance,
    BaseSignalInstance,
    BaseSocket,
    BaseSwitchPort,
    BaseVLAN,
    CallSemantic,
    CompuConst,
    SOMEIPBaseDatatype,
    SOMEIPBaseParameter,
    SOMEIPBaseParameterUnionMember,
    SOMEIPBaseService,
    SOMEIPBaseServiceEvent,
    SOMEIPBaseServiceEventgroup,
    SOMEIPBaseServiceEventgroupReceiver,
    SOMEIPBaseServiceEventgroupSender,
    SOMEIPBaseServiceField,
    SOMEIPBaseServiceInstance,
    SOMEIPBaseServiceInstanceClient,
    SOMEIPBaseServiceMethod,
)


class FlyncParser:
    def __init__(self) -> None:
        # Populated by _parse_channels; declared here so _parse_ecus can rely on it
        # without a hasattr/getattr dance.
        self._ft_by_can_id: dict[tuple[str, int, str], BaseFrameTriggering] = {}
        self._can_frame_triggerings_by_ecu: dict[str, list[BaseFrameTriggering]] = {}
        # (cluster, FLYNC placement key (slot, base cycle, repetition, channel), physical channel "A"/"B") -> frame triggering;
        # (cluster, "A"/"B") -> FIBEX channel name
        self._ft_by_flexray: dict[tuple[str, FlexRayPlacementKey, str], list[BaseFrameTriggering]] = {}
        self._flexray_channel_name: dict[tuple[str, str], str] = {}
        self._services_by_id: dict[tuple[int, int], SOMEIPBaseService] = {}
        self._ecu_by_name: dict[str, BaseECU] = {}
        self._base_pdu_by_name: dict[str, BaseAbstractPDU] = {}
        self._pdu_header_id_by_name: dict[str, int] = {}
        self._eth_pdu_header_id_counter: int = 0
        self._container_pdu_meta: dict[str, tuple[int, dict[str, BaseSignalInstance], str, str]] = {}

    def parse_dir(self, conf_factory: BaseConfigurationFactory, directory: str, verbose: bool = False) -> None:
        """Parse a FLYNC workspace directory and populate conf_factory."""
        if not os.path.isdir(directory):
            raise FileNotFoundError(f"FLYNC workspace directory not found: {directory}")
        workspace_name = os.path.basename(directory.rstrip(os.sep))
        if verbose:
            print(f"Loading FLYNC workspace: {workspace_name} from {directory} (experimental!)")
        workspace = FLYNCWorkspace.load_workspace(workspace_name, directory)
        flync_model = workspace.flync_model
        # Reset per-parse state so the same parser instance can be reused.
        self._services_by_id = {}  # (service_id, major_version) -> SOMEIPBaseService
        self._ecu_by_name = {}  # ecu_name -> base_ecu
        self._ft_by_can_id = {}  # (bus_name, can_id, id_format) → ft object (for CAN interface lookup)
        self._can_frame_triggerings_by_ecu = {}
        self._ft_by_flexray = {}
        self._flexray_channel_name = {}
        self._base_pdu_by_name = {}  # pdu_name -> BasePDU (for socket PDU deployments)
        self._pdu_header_id_by_name = {}  # pdu_name -> header_id (for EthernetPDUInstance)
        self._eth_pdu_header_id_counter = 0
        self._container_pdu_meta = {}  # name -> (length, sig_insts, pdu_type, original_name) for deferred create_pdu
        # In FLYNC 0.13 cross-model references are resolved during workspace load
        # (via pydantic model validators / parent pointers), so model methods such
        # as EthernetInterface.get_controller() work without an active registry.
        self._parse_channels(conf_factory, flync_model, verbose)
        self._parse_services(conf_factory, flync_model, verbose)
        self._parse_ecus(conf_factory, flync_model, verbose)
        self._parse_switches(conf_factory, flync_model, verbose)

    @staticmethod
    def _compu_scale_for(sig: Any) -> tuple[float, float, float] | None:
        """Return (offset, factor, 1.0) for a FLYNC signal, or None if scaling is identity.

        Returns None and logs a warning if offset/factor cannot be coerced to float.
        """
        try:
            factor = float(sig.factor)
            offset = float(sig.offset)
        except (TypeError, ValueError) as e:
            print(
                f"WARNING: Signal {sig.name!r} has non-numeric offset/factor "
                f"(offset={sig.offset!r}, factor={sig.factor!r}): {e}; skipping compu scale"
            )
            return None
        if factor == 1.0 and offset == 0.0:
            return None
        return (offset, factor, 1.0)

    @staticmethod
    def _compu_consts_for(sig: Any) -> list[CompuConst]:
        enc = getattr(sig, "value_encoding", None)
        if enc is None:
            return []
        if isinstance(enc, TextTable):
            return [(e.label, str(e.from_value), str(e.to_value)) for e in enc.entries]
        print(f"WARNING: Signal {sig.name!r} uses value_encoding type {type(enc).__name__}, which has no FIBEX COMPU-METHOD equivalent; skipping")
        return []

    _FLYNC_TO_FIBEX_USAGE_MAPPING = {
        "application": "APPLICATION",
        "bap": "BAP",
        "diag_request": "DIAG-REQUEST",
        "diag_response": "DIAG-RESPONSE",
        "diag_state": "DIAG-STATE",
        "network_management": "NM",
        "other": "OTHER",
        "service": "SERVICE",
        "tpl": "TPL",
        "xcp_pre_configured": "XCP_PRE_CONFIGURED",
        "xcp_runtime_configured": "XCP_RUNTIME_CONFIGURED",
    }

    def _map_pdu_usage(self, pdu: Any) -> str:
        if pdu is None:
            return "APPLICATION"
        return self._FLYNC_TO_FIBEX_USAGE_MAPPING.get(pdu.pdu_usage, "APPLICATION")

    def _map_frame_usage(self, frame: Any) -> str:
        if frame is None:
            return "APPLICATION"
        return self._FLYNC_TO_FIBEX_USAGE_MAPPING.get(frame.frame_usage, "APPLICATION")

    _SIGNAL_DATA_TYPE_TO_FIBEX = {
        SignalDataType.UINT8: "uint8",
        SignalDataType.UINT16: "uint16",
        SignalDataType.UINT32: "uint32",
        SignalDataType.UINT64: "uint64",
        SignalDataType.INT8: "int8",
        SignalDataType.INT16: "int16",
        SignalDataType.INT32: "int32",
        SignalDataType.INT64: "int64",
        SignalDataType.FLOAT32: "float32",
        SignalDataType.FLOAT64: "float64",
    }

    def _parse_channels(self, conf_factory: BaseConfigurationFactory, flync_model: Any, verbose: bool = False) -> None:
        """Parse FLYNC CAN channel config back into the TextFactory."""
        if not (flync_model.communication and flync_model.communication.channels):
            return
        channels = flync_model.communication.channels

        # Pass 1: parse all standard (non-multiplex) PDUs
        base_pdu_by_name: dict[str, BaseAbstractPDU] = {}
        for flync_pdu in channels.pdus or []:
            if isinstance(flync_pdu, MultiplexedPDU):
                continue
            sig_insts: dict[str, BaseSignalInstance] = {}
            for si in flync_pdu.signals:
                sig = si.signal
                basetype = self._SIGNAL_DATA_TYPE_TO_FIBEX.get(sig.data_type, "A_UINT8")
                compu_scale = self._compu_scale_for(sig)
                compu_consts = self._compu_consts_for(sig)
                base_sig = conf_factory.create_signal(
                    sig.name,
                    sig.name,
                    compu_scale,
                    compu_consts,
                    sig.bit_length,
                    0,
                    0,
                    basetype,
                    sig.data_type.natural_bit_width(),
                )
                si_id = sig.name + "_si"
                si_obj = conf_factory.create_signal_instance(
                    si_id,
                    si_id,
                    si.bit_position or 0,
                    si.endianness == "BE",
                )
                si_obj.add_signal(base_sig)
                sig_insts[si_id] = si_obj
            base_pdu: BasePDU | BaseMultiplexPDU = conf_factory.create_pdu(
                flync_pdu.name,
                flync_pdu.name,
                flync_pdu.length,
                self._map_pdu_usage(flync_pdu),
                cast(dict[int, BaseSignalInstance], sig_insts),
            )
            base_pdu_by_name[flync_pdu.name] = base_pdu

        # Map of FLYNC StandardPDU objects by name (multiplex sub-PDUs are referenced
        # from base_pdu_by_name via pdu_ref at parse time).
        std_flync_by_name = {p.name: p for p in channels.pdus or [] if not isinstance(p, MultiplexedPDU)}

        # Pass 2: parse multiplex PDUs (sub-PDUs are already in base_pdu_by_name)
        for flync_pdu in channels.pdus or []:
            if not isinstance(flync_pdu, MultiplexedPDU):
                continue
            base_pdu = self._parse_multiplex_pdu(flync_pdu, conf_factory, base_pdu_by_name, std_flync_by_name)
            base_pdu_by_name[flync_pdu.name] = base_pdu

        # Build frames and frame triggerings; populate per-ECU maps.
        # The FLYNC model may carry the same logical frame more than once (one
        # entry per CAN ID that uses it). Deduplicate identical frames (same
        # name) onto a single base frame and create one CAN frame triggering
        # per entry so every CAN ID still gets its own triggering.
        base_frame_by_name: dict[str, BaseFrame] = {}
        for bus in channels.can_buses or []:
            for flync_frame in bus.frames:
                base_frame = base_frame_by_name.get(flync_frame.name)
                if base_frame is None:
                    pdu_insts: dict[str, BasePDUInstance] = {}
                    for pi in flync_frame.packed_pdus:
                        frame_pdu = base_pdu_by_name.get(pi.pdu_ref)
                        if frame_pdu is None:
                            continue
                        pi_id = pi.pdu_ref + "_pi"
                        pi_obj = conf_factory.create_pdu_instance(
                            pi_id,
                            pi.pdu_ref,
                            pi.bit_position or 0,
                            False,
                            None,
                        )
                        pi_obj.add_pdu(frame_pdu)
                        pdu_insts[pi_id] = pi_obj
                    base_frame = conf_factory.create_frame(
                        flync_frame.name,
                        flync_frame.name,
                        flync_frame.length,
                        self._map_frame_usage(flync_frame),
                        pdu_insts,
                    )
                    base_frame_by_name[flync_frame.name] = base_frame
                ft = conf_factory.create_frame_triggering_can(
                    f"{bus.name}-{flync_frame.name}-0x{flync_frame.can_id:x}_ft",
                    base_frame,
                    flync_frame.can_id,
                    is_extended_id=flync_frame.id_format == "extended_29bit",
                    is_can_fd=flync_frame.type == "can_fd",
                )
                # Index by (bus, CAN ID, id format) so _parse_ecus can look up FTs from
                # can_interfaces (CANFrameRef references frames by CAN ID and id format).
                self._ft_by_can_id[(bus.name, flync_frame.can_id, flync_frame.id_format)] = ft
            # The channel entry in TextFactory is populated via create_interface calls
            # in _parse_ecus — no separate create_channel call needed.

        # FlexRay clusters: one frame triggering per (timing, physical channel).
        # The FIBEX channel names are kept in the cluster description (written by configuration_to_flync).
        for cluster in channels.flexray_clusters or []:
            desc_channels: dict[str, str] = {}
            if cluster.description:
                try:
                    desc = json.loads(cluster.description)
                    if isinstance(desc, dict) and isinstance(desc.get("fibex_channels"), dict):
                        desc_channels = {str(k): str(v) for k, v in desc["fibex_channels"].items()}
                except (TypeError, ValueError):
                    desc_channels = {}
            for phys_ch in cluster.channels:
                default_name = cluster.name if len(cluster.channels) == 1 else f"{cluster.name}_{phys_ch.value}"
                self._flexray_channel_name[(cluster.name, phys_ch.value)] = desc_channels.get(phys_ch.value, default_name)

            for flync_frame in cluster.frames:
                # Deduplicate by frame name (as for CAN): the same logical frame may occur in several
                # clusters or buses; it gets one base frame and one triggering per timing/channel.
                fr_base_frame = base_frame_by_name.get(flync_frame.name)
                if fr_base_frame is None:
                    fr_pdu_insts: dict[str, BasePDUInstance] = {}
                    for pi in flync_frame.packed_pdus:
                        frame_pdu = base_pdu_by_name.get(pi.pdu_ref)
                        if frame_pdu is None:
                            continue
                        pi_id = pi.pdu_ref + "_pi"
                        pi_obj = conf_factory.create_pdu_instance(pi_id, pi.pdu_ref, pi.bit_position or 0, False, None)
                        pi_obj.add_pdu(frame_pdu)
                        fr_pdu_insts[pi_id] = pi_obj
                    fr_base_frame = conf_factory.create_frame(
                        flync_frame.name,
                        flync_frame.name,
                        flync_frame.length,
                        self._map_frame_usage(flync_frame),
                        fr_pdu_insts,
                    )
                    base_frame_by_name[flync_frame.name] = fr_base_frame
                for timing in flync_frame.timings:
                    # cycle_repetition 64 is the FIBEX CYCLE-COUNTER form (see configuration_to_flync)
                    if timing.cycle_repetition == 64:
                        counter: int | None = timing.base_cycle
                        base_cycle: int | None = None
                        repetition: int | None = None
                    else:
                        counter, base_cycle, repetition = None, timing.base_cycle, timing.cycle_repetition
                    for phys_ch in sorted(timing.physical_channels()):
                        fr_ft = conf_factory.create_frame_triggering_flexray(
                            f"{cluster.name}-{flync_frame.name}-{timing.slot_id}-{timing.base_cycle}-{timing.cycle_repetition}-{phys_ch.value}_ft",
                            fr_base_frame,
                            timing.slot_id,
                            counter,
                            base_cycle,
                            repetition,
                        )
                        self._ft_by_flexray.setdefault((cluster.name, timing.key, phys_ch.value), []).append(fr_ft)

        # Parse Ethernet container PDUs (no frame triggerings — frames/PDUs are registered directly).
        for container_pdu in channels.ethernet_pdu_containers or []:
            # Socket PDU carriers are marked by a JSON string in their description field
            # (inside the FLYNC YAML): {"pdu": "<original-pdu-name>"}.  They carry a socket PDU context
            # (original PDU + network header ID) and must NOT be emitted as
            # frames; the original name is used to resolve the socket PDU.
            carrier_original: str | None = None
            if container_pdu.description:
                try:
                    _desc = json.loads(container_pdu.description)
                    if isinstance(_desc, dict) and "pdu" in _desc:
                        carrier_original = str(_desc["pdu"])
                except (TypeError, ValueError):
                    carrier_original = None

            pdu_insts = {}
            sig_insts_for_container: dict[str, BaseSignalInstance] = {}
            for cpdu_ref in container_pdu.contained_pdus:
                cont_pdu = base_pdu_by_name.get(cpdu_ref.pdu_ref)
                if cont_pdu is None:
                    continue
                pi_id = cpdu_ref.pdu_ref + "_pi"
                pi_obj = conf_factory.create_pdu_instance(
                    pi_id,
                    cpdu_ref.pdu_ref,
                    cpdu_ref.offset or 0,
                    False,
                    None,
                )
                pi_obj.add_pdu(cont_pdu)
                pdu_insts[pi_id] = pi_obj
                # Collect signal instances from contained PDUs for the container-level BasePDU.
                cont_base_pdu = cast(BasePDU, cont_pdu)
                if hasattr(cont_base_pdu, "signal_instances") and callable(cont_base_pdu.signal_instances):
                    for si_key, si_obj in (cont_base_pdu.signal_instances() or {}).items():
                        sig_insts_for_container[f"{cpdu_ref.pdu_ref}_{si_key}"] = si_obj
            if carrier_original is None:
                conf_factory.create_frame(
                    container_pdu.name,
                    container_pdu.name,
                    container_pdu.length,
                    "APPLICATION",
                    pdu_insts,
                )
            # Store container metadata for deferred PDU creation.  The actual
            # BasePDU is only created (via create_pdu) when a PDUSender or
            # PDUReceiver deployment references this container, so workspaces
            # that have no such deployments stay identical to the FIBEX output.
            # For socket PDU carriers the original PDU name is kept in the
            # description so the socket PDUs round-trip with the correct name.
            if container_pdu.name not in base_pdu_by_name:
                original_name = carrier_original or container_pdu.name
                self._container_pdu_meta[container_pdu.name] = (
                    container_pdu.length,
                    sig_insts_for_container,
                    self._map_pdu_usage(container_pdu),
                    original_name,
                )

        # Expose PDU lookup for socket deployment parsing (_parse_sockets_for_vlan).
        self._base_pdu_by_name = base_pdu_by_name

        # Build PDU name → header_id map.
        # Container PDUs have an explicit pdu_id; standard/multiplexed PDUs get a synthetic one.
        for container_pdu in channels.ethernet_pdu_containers or []:
            self._pdu_header_id_by_name[container_pdu.name] = container_pdu.pdu_id
        for pdu_name in base_pdu_by_name:
            if pdu_name not in self._pdu_header_id_by_name:
                self._pdu_header_id_by_name[pdu_name] = self._eth_pdu_header_id_counter
                self._eth_pdu_header_id_counter += 1

    def _parse_multiplex_pdu(
        self,
        flync_pdu: Any,
        conf_factory: BaseConfigurationFactory,
        base_pdu_by_name: dict[str, BaseAbstractPDU],
        std_flync_by_name: dict[str, Any] | None = None,
    ) -> BaseMultiplexPDU:
        """Reconstruct a BaseMultiplexPDU from a FLYNC MultiplexedPDU.

        Segment positions are taken from the PDU instances of the mux groups and the static
        group, segment lengths from the referenced PDUs. FLYNC has no segment byte order,
        so segments default to low-high byte order.
        """
        std_by_name = std_flync_by_name or {}

        first_group = flync_pdu.mux_groups[0] if flync_pdu.mux_groups else None
        first_sub_std = std_by_name.get(first_group.pdu.pdu_ref) if first_group is not None else None
        seg_bit_pos = first_group.pdu.bit_position if first_group is not None else None
        seg_bit_len = first_sub_std.length * 8 if first_sub_std is not None else None

        # Reconstruct the switch from the selector signal
        sel = flync_pdu.selector_signal
        sel_is_high_low = sel.endianness == "BE"
        switch = conf_factory.create_multiplex_switch(
            sel.signal.name + "_switch",
            sel.signal.name,
            sel.bit_position or 0,
            sel_is_high_low,
            sel.signal.bit_length,
        )

        # Without any position information, the segment follows the selector
        if seg_bit_pos is None:
            seg_bit_pos = (sel.bit_position or 0) + sel.signal.bit_length
        if seg_bit_len is None:
            seg_bit_len = flync_pdu.length * 8 - seg_bit_pos
        seg_pos = conf_factory.create_multiplex_segment_position(seg_bit_pos, False, seg_bit_len)

        # Build sub-PDUs from the standalone StandardPDUs referenced by the mux groups
        # (PDUInstance.pdu_ref); signal positions are relative to the sub-PDU.
        pdu_instances: dict[int, BasePDU] = {}
        if seg_bit_len <= 0:
            raise ValueError(f"Invalid multiplex segment bit length {seg_bit_len} in PDU {flync_pdu.name!r}")
        for group in flync_pdu.mux_groups:
            switch_code = group.selector_value
            sub_std = std_by_name.get(group.pdu.pdu_ref)
            sub_pdu_name = (sub_std.name if sub_std is not None else None) or f"{flync_pdu.name}_mux{switch_code}"
            sub_byte_len = max(1, seg_bit_len // 8)
            sig_insts: dict[str, BaseSignalInstance] = {}
            for si in (sub_std.signals if sub_std is not None else []):
                sig = si.signal
                basetype = self._SIGNAL_DATA_TYPE_TO_FIBEX.get(sig.data_type, "A_UINT8")
                compu_scale = self._compu_scale_for(sig)
                compu_consts = self._compu_consts_for(sig)
                base_sig = conf_factory.create_signal(sig.name, sig.name, compu_scale, compu_consts, sig.bit_length, 0, 0, basetype, sig.bit_length)
                si_id = sig.name + "_si"
                sub_bit_pos = si.bit_position or 0
                if sub_bit_pos < 0:
                    print(
                        f"WARNING: Signal {sig.name!r} in multiplex PDU {flync_pdu.name!r} "
                        f"has bit_position {si.bit_position} before segment start {seg_bit_pos}; "
                        f"skipping signal"
                    )
                    continue
                si_is_high_low = si.endianness == "BE"
                si_obj = conf_factory.create_signal_instance(si_id, si_id, sub_bit_pos, si_is_high_low)
                si_obj.add_signal(base_sig)
                sig_insts[si_id] = si_obj
            pdu_instances[switch_code] = conf_factory.create_pdu(
                sub_pdu_name,
                sub_pdu_name,
                sub_byte_len,
                self._map_pdu_usage(sub_std if sub_std is not None else flync_pdu),
                cast(dict[int, BaseSignalInstance], sig_insts),
            )

        # Reconstruct static PDU and segment from static_group if present
        static_base_pdu: BasePDU | None = None
        static_segs: list[BaseMultiplexPDUSegmentPosition] = []
        if flync_pdu.static_group is not None:
            static_group = [g for g in flync_pdu.static_group if g.pdu_ref]
            static_std = std_by_name.get(static_group[0].pdu_ref) if static_group else None
            static_sig_insts: dict[str, BaseSignalInstance] = {}
            static_pdu_name = (static_std.name if static_std is not None else None) or f"{flync_pdu.name}_static"
            static_seg_bit_pos = (static_group[0].bit_position if static_group else None) or 0
            static_seg_bit_len = (static_std.length if static_std is not None else flync_pdu.length) * 8
            static_byte_len = max(1, static_seg_bit_len // 8)
            for si in (static_std.signals if static_std is not None else []):
                sig = si.signal
                basetype = self._SIGNAL_DATA_TYPE_TO_FIBEX.get(sig.data_type, "A_UINT8")
                compu_scale = self._compu_scale_for(sig)
                compu_consts = self._compu_consts_for(sig)
                base_sig = conf_factory.create_signal(sig.name, sig.name, compu_scale, compu_consts, sig.bit_length, 0, 0, basetype, sig.bit_length)
                si_id = sig.name + "_si"
                sub_bit_pos = si.bit_position or 0
                si_obj = conf_factory.create_signal_instance(si_id, si_id, sub_bit_pos, si.endianness == "BE")
                si_obj.add_signal(base_sig)
                static_sig_insts[si_id] = si_obj
            static_base_pdu = conf_factory.create_pdu(
                static_pdu_name,
                static_pdu_name,
                static_byte_len,
                self._map_pdu_usage(static_std if static_std is not None else flync_pdu),
                cast(dict[int, BaseSignalInstance], static_sig_insts),
            )
            static_seg = conf_factory.create_multiplex_segment_position(static_seg_bit_pos, False, static_seg_bit_len)
            static_segs = [static_seg]

        static_seg_pdu_combinations = [(static_segs, static_base_pdu)] if static_base_pdu is not None else []
        return conf_factory.create_multiplex_pdu(
            flync_pdu.name,
            flync_pdu.name,
            flync_pdu.length,
            self._map_pdu_usage(flync_pdu),
            switch,
            [seg_pos],
            cast(dict[int, BaseAbstractPDU | None], pdu_instances),
            static_seg_pdu_combinations,
        )

    def _parse_services(self, conf_factory: BaseConfigurationFactory, flync_model: Any, verbose: bool = False) -> None:
        if flync_model.communication is None:
            return
        if flync_model.communication.someip_config is None:
            return
        for svc in flync_model.communication.someip_config.services:
            if verbose:
                print(f"  Parsing service: {svc.name} (0x{svc.id:04x})")
            methods = self._parse_methods(conf_factory, svc.methods or [])
            events = self._parse_events(conf_factory, svc.events or [])
            fields = self._parse_fields(conf_factory, svc.fields or [])
            eventgroups = self._parse_eventgroups(conf_factory, svc.eventgroups or [])
            svc_obj = conf_factory.create_someip_service(
                svc.name,
                svc.id,
                svc.major_version,
                svc.minor_version,
                methods,
                events,
                fields,
                eventgroups,
            )
            self._services_by_id[(svc.id, svc.major_version)] = svc_obj

    def _parse_methods(self, conf_factory: BaseConfigurationFactory, flync_methods: Any) -> dict[int, SOMEIPBaseServiceMethod]:
        methods: dict[int, SOMEIPBaseServiceMethod] = {}
        for method in flync_methods:
            if isinstance(method, SOMEIPRequestResponseMethod):
                calltype: CallSemantic = "REQUEST_RESPONSE"
                outparams = [self._parse_parameter(conf_factory, p, i) for i, p in enumerate(method.output_parameters or [])]
            else:
                calltype = "FIRE_AND_FORGET"
                outparams = []
            inparams = [self._parse_parameter(conf_factory, p, i) for i, p in enumerate(method.input_parameters or [])]
            m = conf_factory.create_someip_service_method(
                method.name,
                method.id,
                calltype,
                method.reliable,
                inparams,
                outparams,
            )
            methods[method.id] = m
        return methods

    def _parse_events(self, conf_factory: BaseConfigurationFactory, flync_events: Any) -> dict[int, SOMEIPBaseServiceEvent]:
        events: dict[int, SOMEIPBaseServiceEvent] = {}
        for event in flync_events:
            params = [self._parse_parameter(conf_factory, p, i) for i, p in enumerate(event.parameters or [])]
            e = conf_factory.create_someip_service_event(
                event.name,
                event.id,
                event.reliable,
                params,
            )
            events[event.id] = e
        return events

    def _parse_fields(self, conf_factory: BaseConfigurationFactory, flync_fields: Any) -> dict[int, SOMEIPBaseServiceField]:
        fields: dict[int, SOMEIPBaseServiceField] = {}
        for field in flync_fields:
            params = [self._parse_parameter(conf_factory, p, i) for i, p in enumerate(field.parameters or [])]
            f = conf_factory.create_someip_service_field(
                field.name,
                field.getter_id,
                field.setter_id,
                field.notifier_id,
                field.reliable,
                field.reliable,
                field.reliable,
                params,
                -1,
                -1,
                -1,
                -1,
                -1,
                -1,
                -1,
                -1,
            )
            key = field.notifier_id or field.getter_id or field.setter_id
            if key is not None:
                fields[key] = f
        return fields

    def _parse_eventgroups(self, conf_factory: BaseConfigurationFactory, flync_eventgroups: Any) -> dict[int, SOMEIPBaseServiceEventgroup]:
        eventgroups: dict[int, SOMEIPBaseServiceEventgroup] = {}
        for eg in flync_eventgroups:
            eventids = set()
            fieldids = set()
            for item in eg.events or []:
                if isinstance(item, SOMEIPEvent):
                    eventids.add(item.id)
                elif isinstance(item, SOMEIPField):
                    if item.notifier_id is not None:
                        fieldids.add(item.notifier_id)
            eg_obj = conf_factory.create_someip_service_eventgroup(
                eg.name,
                eg.id,
                sorted(eventids),
                sorted(fieldids),
            )
            eventgroups[eg.id] = eg_obj
        return eventgroups

    def _parse_parameter(self, conf_factory: BaseConfigurationFactory, param: Any, position: int) -> SOMEIPBaseParameter:
        datatype = self._convert_datatype(conf_factory, param.datatype)
        return conf_factory.create_someip_parameter(
            position,
            param.name,
            param.description or "",
            True,  # we currently only support mandatory in FLYNC
            datatype,
            None,
        )

    @staticmethod
    def _normalize_string_encoding(encoding: str) -> tuple[str, bool]:
        """Map FLYNC encoding names to (chartype, bigendian) as expected by the text factory.

        FLYNC stores directional UTF-16 names ("UTF-16BE", "UTF-16LE") while FIBEX uses
        the plain "UTF-16" chartype with a separate bigendian flag.
        """
        if encoding == "UTF-16BE":
            return "UTF-16", True
        elif encoding == "UTF-16LE":
            return "UTF-16", False
        else:
            return encoding, True

    def _convert_datatype(self, conf_factory: BaseConfigurationFactory, dt: Any) -> SOMEIPBaseDatatype:
        bigendian = getattr(dt, "endianness", "BE") == "BE"

        match dt.type:
            case "uint8":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 8, 8)
            case "uint16":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 16, 16)
            case "uint32":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 32, 32)
            case "uint64":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 64, 64)
            case "int8":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 8, 8)
            case "int16":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 16, 16)
            case "int32":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 32, 32)
            case "int64":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 64, 64)
            case "float32":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 32, 32)
            case "float64":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, bigendian, 64, 64)
            case "boolean":
                return conf_factory.create_someip_parameter_basetype(dt.name, dt.type, True, 8, 8)
            case "fixed_length_string":
                encoding, str_bigendian = self._normalize_string_encoding(dt.encoding)
                return conf_factory.create_someip_parameter_string(
                    dt.name,
                    encoding,
                    str_bigendian,
                    dt.length,
                    dt.length,
                    "ZERO",
                    dt.length_of_length_field,
                    0,
                )
            case "dynamic_length_string":
                encoding, str_bigendian = self._normalize_string_encoding(dt.encoding)
                # Map bit_alignment=8 (FLYNC default/"no alignment") back to pad_to=0 (FIBEX convention)
                pad_to = dt.bit_alignment if dt.bit_alignment > 8 else 0
                return conf_factory.create_someip_parameter_string(
                    dt.name,
                    encoding,
                    str_bigendian,
                    dt.min_length if dt.min_length is not None else 0,
                    dt.max_length if dt.max_length is not None else 0,
                    "ZERO",
                    dt.length_of_length_field,
                    pad_to,
                )
            case "enum":
                base = dt.base_type
                base_bigendian = getattr(base, "endianness", "BE") == "BE"
                _bit_sizes = {
                    "uint8": 8,
                    "uint16": 16,
                    "uint32": 32,
                    "uint64": 64,
                    "int8": 8,
                    "int16": 16,
                    "int32": 32,
                    "int64": 64,
                }
                child: SOMEIPBaseDatatype = conf_factory.create_someip_parameter_basetype(
                    base.name,
                    base.type,
                    base_bigendian,
                    _bit_sizes.get(base.type, 8),
                    _bit_sizes.get(base.type, 8),
                )
                items = [
                    conf_factory.create_someip_parameter_enumeration_item(entry.value, entry.name, entry.description or "")
                    for entry in (dt.entries or [])
                ]
                return conf_factory.create_someip_parameter_enumeration(dt.name, items, child)
            case "struct":
                members = {}
                for pos, member in enumerate(dt.members or []):
                    member_name = member.member_name if member.member_name is not None else member.name
                    m_obj = conf_factory.create_someip_parameter_struct_member(
                        pos, member_name, True, self._convert_datatype(conf_factory, member), None
                    )
                    members[pos] = m_obj
                return conf_factory.create_someip_parameter_struct(dt.name, dt.length_of_length_field, dt.bit_alignment, members)
            case "union":
                union_members: dict[int, SOMEIPBaseParameterUnionMember] = {}
                # Union members carry an explicit discriminator `index` (used at runtime
                # to select which member is active); structs use positional `enumerate`.
                for m in dt.members or []:
                    u_obj = conf_factory.create_someip_parameter_union_member(
                        m.index, m.name, m.mandatory, self._convert_datatype(conf_factory, m.type)
                    )
                    union_members[m.index] = u_obj
                return conf_factory.create_someip_parameter_union(
                    dt.name,
                    dt.length_of_length_field,
                    dt.length_of_type_field,
                    dt.bit_alignment,
                    union_members,
                )
            case "array":
                dims = {}
                for i, dim in enumerate(dt.dimensions or []):
                    if dim.kind == "fixed":
                        lower = dim.length or 0
                        upper = dim.length or 0
                        lol = 0
                    else:
                        lower = dim.lower_limit or 0
                        upper = dim.upper_limit or 0
                        lol = dim.length_of_length_field or 0
                    pad = dim.bit_alignment or 0
                    dim_num = i + 1  # FIBEX uses 1-based dimension numbering
                    dims[dim_num] = conf_factory.create_someip_parameter_array_dim(dim_num, lower, upper, lol, pad)
                child = self._convert_datatype(conf_factory, dt.element_type)
                return conf_factory.create_someip_parameter_array(dt.name, dims, child)
            case "bitfield":
                bitfield_items = [conf_factory.create_someip_parameter_bitfield_item(entry.bitposition, entry.name) for entry in (dt.fields or [])]
                # Create a basetype child based on bitfield length
                length = getattr(dt, "length", None)
                if length is None:
                    raise ValueError(f"Bitfield {dt.name!r} is missing required 'length' attribute")
                if length == 8:
                    child = conf_factory.create_someip_parameter_basetype(dt.name, "uint8", True, length, length)
                elif length == 16:
                    child = conf_factory.create_someip_parameter_basetype(dt.name, "uint16", True, length, length)
                elif length == 32:
                    child = conf_factory.create_someip_parameter_basetype(dt.name, "uint32", True, length, length)
                else:
                    raise ValueError(f"Unsupported bitfield length {length} for {dt.name!r}; expected 8, 16, or 32")

                return conf_factory.create_someip_parameter_bitfield(dt.name, bitfield_items, child)
            case "typedef":
                child = self._convert_datatype(conf_factory, dt.datatyperef)
                return conf_factory.create_someip_parameter_typedef(dt.name, dt.name, child)
            case _:
                # Fallback for unknown types: treat as UINT8
                return conf_factory.create_someip_parameter_basetype(getattr(dt, "name", "unknown"), "uint8", True, 8, 8)

    def _parse_ecus(self, conf_factory: BaseConfigurationFactory, flync_model: Any, verbose: bool = False) -> None:
        for ecu in flync_model.ecus:
            if verbose:
                print(f"  Parsing ECU: {ecu.name}")
            controllers: list[BaseController] = []
            for controller in ecu.controllers:
                interfaces: list[BaseInterface] = []
                for eth_iface in controller.ethernet_interfaces or []:
                    ctrl_iface = eth_iface.interface_config
                    for virt_iface in ctrl_iface.virtual_interfaces:
                        ips: list[str] = []
                        for addr in virt_iface.addresses:
                            ip_str = str(addr.address)
                            ips.append(ip_str)
                            if isinstance(addr, IPv4AddressEndpoint):
                                conf_factory.add_ipv4_address_config(ip_str, str(addr.ipv4netmask))
                            elif hasattr(addr, "ipv6prefix"):
                                # Handle IPv6AddressEndpoint
                                conf_factory.add_ipv6_address_config(ip_str, addr.ipv6prefix)
                        sockets = self._parse_sockets_for_vlan(conf_factory, eth_iface, virt_iface.vlanid, set(ips))
                        iface = conf_factory.create_interface(
                            virt_iface.name,
                            virt_iface.vlanid,
                            ips,
                            sockets,
                            {},
                            {},
                            None,
                        )
                        interfaces.append(iface)
                # Reconstruct CAN frame triggerings from can_interfaces.
                # CANFrameRef references frames by (CAN ID, id format) on the interface's bus_ref.
                for can_iface in controller.can_interfaces or []:
                    out_fts: dict[str, BaseFrameTriggering] = {}
                    in_fts: dict[str, BaseFrameTriggering] = {}
                    for fr in can_iface.sender_frames or []:
                        ft = self._ft_by_can_id.get((can_iface.bus_ref, fr.frame_ref, fr.id_format))
                        if ft:
                            out_fts[ft.calc_key()] = ft
                    for fr in can_iface.receiver_frames or []:
                        ft = self._ft_by_can_id.get((can_iface.bus_ref, fr.frame_ref, fr.id_format))
                        if ft:
                            in_fts[ft.calc_key()] = ft
                    iface = conf_factory.create_interface(
                        can_iface.bus_ref,
                        None,
                        [],
                        [],
                        in_fts,
                        out_fts,
                        None,
                    )
                    interfaces.append(iface)
                # Reconstruct FlexRay interfaces: one FIBEX-style interface per port (= physical channel) of the controller.
                for fr_iface in controller.flexray_interfaces or []:
                    fr_cluster = fr_iface.bus_ref
                    if fr_cluster is None:
                        print(f"WARNING: FlexRay interface {fr_iface.name} of {ecu.name} is not wired to a cluster; skipping")
                        continue
                    for fr_port in sorted(fr_iface.ports, key=lambda p: p.channel.value):
                        phys_ch = fr_port.channel.value
                        fr_out: dict[str, BaseFrameTriggering] = {}
                        fr_in: dict[str, BaseFrameTriggering] = {}
                        # A FlexRayFrameRef names one placement of the cluster schedule; only its triggering on this port's channel counts.
                        for ref, target in [(r, fr_out) for r in fr_iface.sender_frames] + [(r, fr_in) for r in fr_iface.receiver_frames]:
                            for fr_ft in self._ft_by_flexray.get((fr_cluster, ref.key, phys_ch), []):
                                target[fr_ft.calc_key()] = fr_ft
                        iface = conf_factory.create_interface(
                            self._flexray_channel_name.get((fr_cluster, phys_ch), f"{fr_cluster}_{phys_ch}"),
                            None,
                            [],
                            [],
                            fr_in,
                            fr_out,
                            cast(Any, phys_ch),
                        )
                        interfaces.append(iface)
                ctrl = conf_factory.create_controller(controller.name, interfaces)
                controllers.append(ctrl)
            base_ecu = conf_factory.create_ecu(ecu.name, controllers)
            self._ecu_by_name[ecu.name] = base_ecu

    @staticmethod
    def _deployment_service_id(dep: Any) -> int | None:
        """Resolve a deployment's service ID, returning None if not coercible."""
        svc = dep.service
        if hasattr(svc, "id"):
            return cast(int | None, svc.id)
        try:
            return int(svc)
        except (TypeError, ValueError):
            return None

    def _resolve_pdu(self, conf_factory: BaseConfigurationFactory, pdu_ref: Any) -> BaseAbstractPDU | None:
        """Look up a PDU by name, creating it on demand for container PDUs.

        Standard and multiplexed PDUs are registered in _base_pdu_by_name during
        _parse_channels.  Container PDUs are only materialised here when a
        PDUSender/PDUReceiver deployment actually references them, so workspaces
        without such deployments keep exactly the same output as the FIBEX path.
        """
        base_pdu = self._base_pdu_by_name.get(pdu_ref)
        if base_pdu is not None:
            return base_pdu
        meta = self._container_pdu_meta.get(pdu_ref)
        if meta is None:
            return None
        length, sig_insts, pdu_type, original_name = meta
        # Reuse a channel PDU with the same original name (socket PDUs may also
        # be regular channel PDUs) so content and signals stay identical.
        existing = self._base_pdu_by_name.get(original_name)
        if existing is not None:
            self._base_pdu_by_name[pdu_ref] = existing
            return existing
        base_pdu = conf_factory.create_pdu(
            original_name,
            original_name,
            length,
            pdu_type,
            cast(dict[int, BaseSignalInstance], sig_insts),
        )
        self._base_pdu_by_name[pdu_ref] = base_pdu
        return base_pdu

    def _parse_sockets_for_vlan(
        self,
        conf_factory: BaseConfigurationFactory,
        eth_iface: Any,
        vlanid: Any,
        virt_ips: set[str] | None = None,
    ) -> list[BaseSocket]:
        sockets: list[BaseSocket] = []
        for socket_container in eth_iface.sockets or []:
            if socket_container.vlan_id != vlanid:
                continue
            for socket in socket_container.sockets or []:
                # Filter unicast sockets by endpoint IP so that only the owning
                # virtual interface (controller) shows them, not every interface
                # on the same VLAN.
                if virt_ips and socket.endpoint_type != "multicast":
                    if str(socket.endpoint_address) not in virt_ips:
                        continue
                proto = socket.protocol
                serviceinstances: list[SOMEIPBaseServiceInstance] = []
                serviceinstanceclients: list[SOMEIPBaseServiceInstanceClient] = []
                eventhandlers: list[SOMEIPBaseServiceEventgroupSender] = []
                eventgroupreceivers: list[SOMEIPBaseServiceEventgroupReceiver] = []
                incoming_pdus: list[BaseEthernetPDUInstance] = []
                outgoing_pdus: list[BaseEthernetPDUInstance] = []

                for dep_union in socket.deployments or []:
                    dep = dep_union.root
                    if isinstance(dep, SOMEIPServiceProvider):
                        svc_id = self._deployment_service_id(dep)
                        if svc_id is None:
                            print(f"WARNING: Skipping SOMEIPServiceProvider on socket {socket.name!r}: non-coercible service ref {dep.service!r}")
                            continue
                        svc_obj = self._services_by_id.get((svc_id, dep.major_version))
                        if svc_obj is not None:
                            try:
                                si = conf_factory.create_someip_service_instance(svc_obj, dep.instance_id, 1)
                                serviceinstances.append(si)
                                provided_names = dep.provided_eventgroups
                                for eg in svc_obj.eventgroups().values():
                                    if provided_names is None or eg.name() in provided_names:
                                        sender = conf_factory.create_someip_service_eventgroup_sender(si, eg.id())
                                        eventhandlers.append(sender)
                            except (ValueError, TypeError, AttributeError) as e:
                                print(f"WARNING: Could not create service instance: {type(e).__name__}: {e}")
                    elif isinstance(dep, SOMEIPServiceConsumer):
                        svc_id = self._deployment_service_id(dep)
                        if svc_id is None:
                            print(f"WARNING: Skipping SOMEIPServiceConsumer on socket {socket.name!r}: non-coercible service ref {dep.service!r}")
                            continue
                        svc_obj = self._services_by_id.get((svc_id, dep.major_version))
                        if svc_obj is not None:
                            try:
                                sic = conf_factory.create_someip_service_instance_client(svc_obj, dep.instance_id, 1, None)
                                serviceinstanceclients.append(sic)
                                consumed_names = dep.consumed_eventgroups
                                for eg in svc_obj.eventgroups().values():
                                    if consumed_names is None or eg.name() in consumed_names:
                                        receiver = conf_factory.create_someip_service_eventgroup_receiver(
                                            cast(SOMEIPBaseServiceInstance, sic), eg.id(), None
                                        )
                                        eventgroupreceivers.append(receiver)
                            except (ValueError, TypeError, AttributeError) as e:
                                print(f"WARNING: Could not create service instance client: {type(e).__name__}: {e}")
                    elif isinstance(dep, PDUSender):
                        base_pdu = self._resolve_pdu(conf_factory, dep.pdu_ref)
                        header_id = self._pdu_header_id_by_name.get(dep.pdu_ref)
                        if base_pdu is not None and header_id is not None:
                            eth_pdu_inst = conf_factory.create_ethernet_pdu_instance(dep.pdu_ref, header_id)
                            eth_pdu_inst.add_pdu(base_pdu)
                            outgoing_pdus.append(eth_pdu_inst)
                    elif isinstance(dep, PDUReceiver):
                        base_pdu = self._resolve_pdu(conf_factory, dep.pdu_ref)
                        header_id = self._pdu_header_id_by_name.get(dep.pdu_ref)
                        if base_pdu is not None and header_id is not None:
                            eth_pdu_inst = conf_factory.create_ethernet_pdu_instance(dep.pdu_ref, header_id)
                            eth_pdu_inst.add_pdu(base_pdu)
                            incoming_pdus.append(eth_pdu_inst)

                s = conf_factory.create_socket(
                    socket.name,
                    str(socket.endpoint_address),
                    proto,
                    socket.port_no,
                    serviceinstances,
                    serviceinstanceclients,
                    eventhandlers,
                    eventgroupreceivers,
                )

                for pdu_inst in incoming_pdus:
                    s.add_incoming_pdu(pdu_inst)
                for pdu_inst in outgoing_pdus:
                    s.add_outgoing_pdu(pdu_inst)

                sockets.append(s)
        return sockets

    def _find_unused_controller(self, base_ecu: BaseECU) -> BaseController | None:
        """Find a controller on the ECU that is not yet connected to a switch port.
        Returns the controller or None if all are used."""
        for ctrl in base_ecu.controllers():
            if ctrl.get_switch_port() is None:
                return ctrl
        return None

    def _parse_switches(self, conf_factory: BaseConfigurationFactory, flync_model: Any, verbose: bool = False) -> None:
        """Parse FLYNC switches and reconstruct BaseSwitchPort connections."""
        # Pass 1: Create all BaseSwitchPorts (unconnected) and BaseSwitches.
        # swport_map: (ecu_name, switch_name, sp_name) -> BaseSwitchPort
        # Port names are only unique within a single switch, so we must
        # disambiguate by the owning switch when an ECU has multiple switches.
        swport_map: dict[tuple[str, str, str], BaseSwitchPort] = {}

        for ecu in flync_model.ecus:
            if not ecu.switches:
                continue
            base_ecu = self._ecu_by_name.get(ecu.name)
            if base_ecu is None:
                continue
            for sw in ecu.switches:
                if verbose:
                    print(f"  Parsing switch: {sw.name} in ECU {ecu.name}")
                sp_list: list[BaseSwitchPort] = []
                for flync_sp in sw.ports:
                    # Collect VLAN memberships for this port from the switch's VLANEntry list.
                    vlans: list[BaseVLAN] = []
                    for vlan_entry in sw.vlans or []:
                        if flync_sp.name in (vlan_entry.ports or []):
                            # Convert FLYNC's VLAN ID 0 (untagged) to None for FIBEX compatibility
                            vlan_id = vlan_entry.id if vlan_entry.id != 0 else None
                            vlans.append(conf_factory.create_vlan(vlan_entry.name, vlan_id, vlan_entry.default_priority))
                    sp = conf_factory.create_switch_port(flync_sp.name, None, None, None, vlans)
                    sp_list.append(sp)
                    swport_map[(ecu.name, sw.name, flync_sp.name)] = sp
                conf_factory.create_switch(sw.name, base_ecu, sp_list)

        # Pass 2: Wire connections between switch ports.
        for ecu in flync_model.ecus:
            if not ecu.switches:
                continue
            base_ecu = self._ecu_by_name.get(ecu.name)
            if base_ecu is None:
                continue
            for sw in ecu.switches:
                for flync_sp in sw.ports:
                    base_sp = swport_map.get((ecu.name, sw.name, flync_sp.name))
                    if base_sp is None:
                        continue

                    comp = flync_sp.connected_component

                    if comp is None:
                        # Management port (no topology entry): connect to an unused controller.
                        if base_sp.connected_to_ecu_ctrl() is None:
                            unused_ctrl = self._find_unused_controller(base_ecu)
                            if unused_ctrl is not None:
                                base_sp.set_connected_ctrl(unused_ctrl)
                            elif verbose:
                                print(
                                    f"WARNING: No unused controller available for switch port {cast(Any, base_sp).name()} on ECU {base_ecu.name()}"
                                )

                    elif comp.type == "controller_interface":
                        # CPU/management port wired via SwitchPortToControllerInterface.
                        # Find the matching FIBEX BaseController by name and connect.
                        if base_sp.connected_to_ecu_ctrl() is None:
                            try:
                                flync_ctrl = comp.get_controller()
                            except Exception:
                                flync_ctrl = None
                            if flync_ctrl is not None:
                                for base_ctrl in base_ecu.controllers():
                                    if base_ctrl.name() == flync_ctrl.name:
                                        base_sp.set_connected_ctrl(base_ctrl)
                                        break
                            elif verbose:
                                print(
                                    f"WARNING: Could not resolve controller for CPU switch port {cast(Any, base_sp).name()} on ECU {base_ecu.name()}"
                                )

                    elif comp.type == "switch_port":
                        # switch_to_switch_same_ecu: peer is a SwitchPort on the same ECU.
                        peer_base_sp = swport_map.get((ecu.name, comp.get_switch().name, comp.name))
                        if peer_base_sp is not None:
                            if base_sp.connected_to_port() is None:
                                base_sp.set_connected_port(peer_base_sp)
                            if peer_base_sp.connected_to_port() is None:
                                peer_base_sp.set_connected_port(base_sp)

                    elif comp.type == "ecu_port":
                        # Find the external ECUPort peer via connected_components.
                        peer_ecu_port = next(
                            (c for c in comp.connected_components if c.type == "ecu_port"),
                            None,
                        )
                        if peer_ecu_port is None:
                            continue

                        # Check if peer has an internal switch port (switch-to-switch).
                        peer_internal = peer_ecu_port.get_internal_connected_component(None)

                        if peer_internal is not None and peer_internal.type == "switch_port":
                            # Switch-to-switch connection.
                            peer_ecu_obj = peer_ecu_port.ecu
                            if peer_ecu_obj is None:
                                continue
                            peer_base_sp = swport_map.get((peer_ecu_obj.name, peer_internal.get_switch().name, peer_internal.name))
                            if peer_base_sp is not None:
                                if base_sp.connected_to_port() is None:
                                    base_sp.set_connected_port(peer_base_sp)
                                if peer_base_sp.connected_to_port() is None:
                                    peer_base_sp.set_connected_port(base_sp)
                        else:
                            # Incoherent: peer ECU has no switch port.
                            # If the peer ECUPort has an internal ControllerInterface
                            # (set via ECUPortToControllerInterface), use it directly so
                            # we get the right controller even when an endpoint ECU has
                            # multiple controllers each connecting to a different switch port.
                            peer_ecu_obj = peer_ecu_port.ecu
                            if peer_ecu_obj is None:
                                continue
                            peer_base_ecu = self._ecu_by_name.get(peer_ecu_obj.name)
                            if peer_base_ecu is not None and base_sp.connected_to_ecu_ctrl() is None:
                                resolved = False
                                if peer_internal is not None and peer_internal.type == "controller_interface":
                                    try:
                                        flync_ctrl = peer_internal.get_controller()
                                    except Exception:
                                        flync_ctrl = None
                                    if flync_ctrl is not None:
                                        for base_ctrl in peer_base_ecu.controllers():
                                            if base_ctrl.name() == flync_ctrl.name:
                                                base_sp.set_connected_ctrl(base_ctrl)
                                                resolved = True
                                                break
                                if not resolved:
                                    unused_ctrl = self._find_unused_controller(peer_base_ecu)
                                    if unused_ctrl is not None:
                                        base_sp.set_connected_ctrl(unused_ctrl)
                                    elif verbose:
                                        print(
                                            f"WARNING: No unused controller available for switch port "
                                            f"{cast(Any, base_sp).name()} on ECU {peer_base_ecu.name()}"
                                        )

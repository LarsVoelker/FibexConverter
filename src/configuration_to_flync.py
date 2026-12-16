#!/usr/bin/python

# Automotive configuration file scripts
# Copyright (C) 2015-2026  Dr. Lars Voelker
# Copyright (C) 2018-2019  Dr. Lars Voelker, BMW AG
# Copyright (C) 2020-2026  Dr. Lars Voelker, Technica Engineering GmbH
# Copyright (C) 2025-2026  Regina Leis, Technica Engineering GmbH
# Copyright (C) 2025-2026  Yav Tomar, Technica Engineering GmbH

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

import argparse
import ipaddress
import json
import os.path
import re
import time
from typing import Any, Literal, cast

from flync.core.datatypes.macaddress import FLYNCMacAddress
from flync.model.flync_4_bus import (
    FlexRayChannelName,
    FlexRayCluster,
    FlexRayClusterTiming,
    FlexRayFrame,
    FlexRayFrameChannel,
    FlexRayFrameTiming,
)
from flync.model.flync_4_bus.can_bus import CANBaudRate, CANBus
from flync.model.flync_4_communication import FLYNCChannelConfig, FLYNCCommunicationConfig
from flync.model.flync_4_ecu import (
    BASET1,
    ECU,
    RGMII,
    CANFDTransceiver,
    CANPort,
    CANTransceiver,
    Controller,
    EthernetInterface,
    EthernetPort,
    FlexRayFrameRef,
    FlexRayInterface,
    FlexRayPort,
    InternalTopology,
)
from flync.model.flync_4_ecu.can_interface import CANInterface
from flync.model.flync_4_ecu.controller import EthernetInterfaceConfig, VirtualControllerInterface
from flync.model.flync_4_ecu.internal_topology import (
    ECUPortToControllerInterface,
    ECUPortToSwitchPort,
    InternalConnectionUnion,
    SwitchPortToControllerInterface,
    SwitchPortToSwitchPort,
)
from flync.model.flync_4_ecu.socket_container import SocketContainer
from flync.model.flync_4_ecu.sockets import DeploymentUnion, IPv4AddressEndpoint, IPv6AddressEndpoint, SocketTCP, SocketUDP, TCPOption
from flync.model.flync_4_ecu.switch import Switch as FLYNCSwitch
from flync.model.flync_4_ecu.switch import SwitchConfig as FLYNCSwitchConfig
from flync.model.flync_4_ecu.switch import SwitchPort as FLYNCSwitchPort
from flync.model.flync_4_ecu.switch import VLANEntry
from flync.model.flync_4_metadata import BaseVersion, ECUMetadata, EmbeddedMetadata, SOMEIPServiceMetadata, SystemMetadata
from flync.model.flync_4_signal.can_frame_ref import CANFrameRef
from flync.model.flync_4_signal.frame import CANFDFrame, CANFrame, J1939Frame
from flync.model.flync_4_signal.pdu import ContainedPDURef, ContainerPDU, ContainerPDUHeader, MultiplexedPDU, MuxGroup, PDUInstance, StandardPDU
from flync.model.flync_4_signal.pdu_deployment import PDUReceiver, PDUSender
from flync.model.flync_4_signal.signal import Signal, SignalDataType, SignalInstance
from flync.model.flync_4_signal.value_encoding import TextEntry, TextTable
from flync.model.flync_4_someip import (
    SDConfig,
    SDTimings,
    SOMEIPConfig,
    SOMEIPEvent,
    SOMEIPEventgroup,
    SOMEIPEventTimings,
    SOMEIPField,
    SOMEIPFieldTimings,
    SOMEIPFireAndForgetMethod,
    SOMEIPMethodTimings,
    SOMEIPParameter,
    SOMEIPRequestResponseMethod,
    SOMEIPServiceConsumer,
    SOMEIPServiceInterface,
    SOMEIPServiceProvider,
    SOMEIPTimingProfile,
)
from flync.model.flync_4_someip.someip_complex_datatypes import AllTypes, Typedef

# Import FLYNC datatypes for parameter conversion
from flync.model.flync_4_someip.someip_simple_datatypes import (
    Boolean,
    DynamicLengthString,
    Enum,
    EnumEntry,
    FixedLengthString,
    Float32,
    Float64,
    Floats,
    Int8,
    Int16,
    Int32,
    Int64,
    Ints,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
)
from flync.model.flync_4_topology import (
    CANBusConnection,
    CANBusNode,
    CANTopology,
    EthernetMultidropConnection,
    EthernetPointToPointConnection,
)
from flync.model.flync_4_topology import EthernetTopology as SystemTopology
from flync.model.flync_4_topology import FlexRayClusterConnection, FlexRayClusterNode, FlexRayTopology, FLYNCTopology
from flync.model.flync_model import FLYNCModel
from flync.sdk.workspace.flync_workspace import FLYNCWorkspace, WorkspaceConfiguration
from ruamel.yaml import YAML

from configuration_base_classes import (
    BaseAbstractPDU,
    BaseConfigurationFactory,
    BaseController,
    BaseECU,
    BaseEthernetPDUInstance,
    BaseFrame,
    BaseFrameTriggering,
    BaseFrameTriggeringCAN,
    BaseFrameTriggeringFlexRay,
    BaseInterface,
    BaseMultiplexPDU,
    BaseMultiplexPDUSegmentPosition,
    BaseMultiplexPDUSwitch,
    BasePDU,
    BasePDUInstance,
    BaseSignal,
    BaseSignalInstance,
    BaseSocket,
    BaseSwitchPort,
    BaseVLAN,
    CompuConst,
    SOMEIPBaseDatatype,
    SOMEIPBaseParameter,
    SOMEIPBaseParameterArray,
    SOMEIPBaseParameterBasetype,
    SOMEIPBaseParameterBitfield,
    SOMEIPBaseParameterEnumeration,
    SOMEIPBaseParameterString,
    SOMEIPBaseParameterStruct,
    SOMEIPBaseParameterTypedef,
    SOMEIPBaseParameterUnion,
    SOMEIPBaseService,
    SOMEIPBaseServiceEvent,
    SOMEIPBaseServiceEventgroup,
    SOMEIPBaseServiceField,
    SOMEIPBaseServiceMethod,
    read_csv_to_dict,
)
from parser_dispatcher import (
    is_file_or_dir_valid,
    is_file_valid,
    parse_input_files,
    parser_formats,
)

FLYNC_VERSION = "0.14.0"

FLYNCUsage = Literal[
    "application",
    "bap",
    "diag_request",
    "diag_response",
    "diag_state",
    "network_management",
    "other",
    "service",
    "tpl",
    "xcp_pre_configured",
    "xcp_runtime_configured",
]

g_gen_portid = False


def _fibex_endianness_to_flync(is_high_low_byte_order: bool) -> Literal["BE", "LE"]:
    """Map a FIBEX is-high-low-byte-order flag to FLYNC 'BE'/'LE'."""
    return "BE" if is_high_low_byte_order else "LE"


def _use_eventgroup_name_references(target_dir: str) -> None:
    """Rewrite generated SOME/IP service files to reference eventgroup members by name.

    FLYNC writes every eventgroup entry as a full copy of the referenced event or
    field.  Its YAML dumper folds long strings at column 80, and a fold that hits a
    run of spaces drops one of them.  The eventgroup copy is nested deeper than the
    service-level copy, so both copies can end up with slightly different
    descriptions.  FLYNC then compares the eventgroup entry with the service's
    events/fields by value and rejects the file ("Eventgroup references ... which is
    not in events/fields of Service ...").

    ``eventgroups[].events`` also accepts plain names, which FLYNC resolves after
    loading.  Using names keeps a single serialized copy of each event/field and
    therefore avoids the divergence.  Entries whose name is not unique within the
    service are left inline.
    """
    services_dir = os.path.join(target_dir, "communication", "someip", "services")
    if not os.path.isdir(services_dir):
        return

    yaml = YAML(typ="rt")
    yaml.default_flow_style = False
    yaml.allow_unicode = True
    # Never fold long strings: folding may drop meaningful spaces (which is the
    # bug this rewrite works around in the first place).
    yaml.width = 10_000_000

    for filename in sorted(os.listdir(services_dir)):
        if not filename.endswith(".flync.yaml"):
            continue
        path = os.path.join(services_dir, filename)
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.load(f)
        if not isinstance(data, dict) or not data.get("eventgroups"):
            continue

        name_counts: dict[str, int] = {}
        for key in ("events", "fields"):
            for entry in data.get(key) or []:
                if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                    name_counts[entry["name"]] = name_counts.get(entry["name"], 0) + 1

        changed = False
        for eventgroup in data.get("eventgroups") or []:
            if not isinstance(eventgroup, dict) or not isinstance(eventgroup.get("events"), list):
                continue
            entries: list[Any] = []
            for entry in eventgroup["events"]:
                name = entry.get("name") if isinstance(entry, dict) else None
                if isinstance(name, str) and name_counts.get(name) == 1:
                    entries.append(name)
                    changed = True
                else:
                    entries.append(entry)
                    if isinstance(name, str):
                        print(f"WARNING: Keeping inline eventgroup member {name!r} in {filename}: its name is not unique in the service")
            eventgroup["events"] = entries

        if changed:
            with open(path, "w", encoding="utf-8") as f:
                yaml.dump(data, f)


class SOMEIPParameterTypedef(SOMEIPBaseParameterTypedef):
    def __init__(self, globalid: int | str, name: str, name2: str, child: SOMEIPBaseDatatype) -> None:
        super(SOMEIPParameterTypedef, self).__init__(name, name2, child)
        self._globalid = int(globalid)

    def globalid(self) -> int:
        return self._globalid


class SimpleConfigurationFactory(BaseConfigurationFactory):
    def __init__(self) -> None:
        self.__param_typedefs_children: dict[int, SOMEIPParameter] = dict()
        self.__globalid_typedefs: int = 1

        self.__flync_model: FLYNCModel | None = None
        self.__flync_workspace: FLYNCWorkspace | None = None

        self.__flync_ecus: list[ECU] = list()
        self.__flync_connections: list[EthernetPointToPointConnection] = list()
        self.__fr_fts: dict[str, BaseFrameTriggeringFlexRay] = {}  # all FlexRay frame triggerings by ID
        self.__fr_layout: dict[str, Any] | None = None  # cached FlexRay cluster layout (see _flexray_layout)
        # cluster name -> FLYNC placement (slot, base_cycle, cycle_repetition, channel) -> sending controller
        self.__fr_senders: dict[str, dict[tuple[int, int, int, FlexRayFrameChannel], str]] = {}
        # cluster name -> (frame name, slot, base_cycle, cycle_repetition) -> channel of the FlexRay timings that made it into FLYNC
        self.__fr_built_placements: dict[str, dict[tuple[str, int, int, int], FlexRayFrameChannel]] = {}
        self.__flync_fr_cluster_ports: dict[str, list[str]] = {}  # FlexRay cluster name -> FlexRay port names on it
        self.__fd_buses: set[str] = set()  # CAN bus names carrying CAN FD frames
        self.__flync_can_bus_ports: dict[str, list[str]] = {}  # CAN bus name -> CAN port names on it

        self.__base_ecus: dict[str, BaseECU] = {}  # ecu_name -> BaseECU
        self.__base_vlan_name_to_id: dict[str, int] = {}  # vlan_name -> int vlan_id
        self.__ipv4_netmasks: dict[str, str] = {}  # ip_str -> netmask_str
        self.__ipv6_prefix_lengths: dict[str, str] = {}  # exploded_ip_str -> prefixlen_str
        self.__mac_counter = 0

        # CAN signal/PDU/frame/cluster data collected during FIBEX parsing
        self.__cluster_info: dict[str, dict[str, Any]] = {}  # cluster_id → {name, speed, protocol, channel_refs}
        self.__channel_to_cluster: dict[str, str] = {}  # channel_ref → cluster_id
        self.__can_signals: dict[str, BaseSignal] = {}  # signal_id → BaseSignal
        self.__can_pdus: dict[str, BasePDU | BaseMultiplexPDU] = {}  # pdu_id → BasePDU
        self.__mux_sub_pdu_ids: set[str] = set()  # IDs of PDUs that are sub-PDUs of a mux PDU (not written as standalone FLYNC files)
        self.__can_frames: dict[str, BaseFrame] = {}  # frame_id → BaseFrame
        self.__eth_pdu_insts: dict[int | None, BaseEthernetPDUInstance] = {}  # header_id → BaseEthernetPDUInstance
        self.__socket_pdu_insts: list[BaseEthernetPDUInstance] = []  # EthernetPDUInstances attached to sockets (in/out)
        self.__can_fts: dict[str, BaseFrameTriggeringCAN] = {}  # ft_id → BaseFrameTriggeringCAN
        self.__ft_to_channel: dict[str, str] = {}  # ft.id() → channel_name
        self.__ecu_frame_fts: dict[str, dict[str, list[BaseFrameTriggering]]] = {}  # ecu_name → {out: [ft,...], in: [ft,...]}

        self.__flync_someip_services: list[SOMEIPServiceInterface] = list()
        self.__flync_tcp_profile = TCPOption(tcp_profile_id=1)
        self.__flync_someip_timings = SOMEIPTimingProfile(
            profiles=[
                SOMEIPEventTimings(type="event", profile_id="event_default", debounce=5, max_retention=5),
                SOMEIPFieldTimings(type="field", profile_id="field_default", notifier_debounce=5, notifier_max_retention=5),
                SOMEIPMethodTimings(type="method", profile_id="method_default", req_debounce=5, req_max_retention=5, res_max_retention=5),
            ]
        )

        self.__flync_someipsd_addr = ipaddress.IPv4Address("224.0.0.1")
        self.__flync_someipsd_port = 30490
        self.__flync_someipsd_timings = list()

        self.__flync_someipsd_timings.append(
            SDTimings(
                profile_id="default",
                initial_delay_min=10,
                initial_delay_max=10,
                repetitions_base_delay=30,
                repetitions_max=3,
                request_response_delay_min=10,
                request_response_delay_max=10,
                offer_ttl=3,
                subscribe_ttl=3,
            )
        )

    def base_ecus(self) -> dict[str, BaseECU]:
        return self.__base_ecus

    # -------------------------------------------------------------------------
    # Overrides to track FIBEX base objects for topology generation
    # -------------------------------------------------------------------------

    def create_ecu(self, name: str, controllers: list[BaseController]) -> BaseECU:
        ret = super().create_ecu(name, controllers)
        self.base_ecus()[name] = ret
        # Collect per-ECU frame triggerings for CAN bus building
        out_fts: list[BaseFrameTriggering] = []
        in_fts: list[BaseFrameTriggering] = []
        for ctrl in controllers:
            for iface in ctrl.interfaces():
                out_fts.extend(iface.frame_triggerings_out().values())
                in_fts.extend(iface.frame_triggerings_in().values())
        self.__ecu_frame_fts[name] = {"out": out_fts, "in": in_fts}
        return ret

    def add_cluster_info(self, cluster_id: str, name: str, speed: int, protocol: str, channel_refs: list[str]) -> None:
        self.__cluster_info[cluster_id] = {"name": name, "speed": speed, "protocol": protocol, "channel_refs": channel_refs}
        for ch_ref in channel_refs:
            self.__channel_to_cluster[ch_ref] = cluster_id

    def create_signal(
        self,
        id: str,
        name: str,
        compu_scale: tuple[float, float, float] | None,
        compu_consts: list[CompuConst] | None,
        bit_len: int,
        min_len: int,
        max_len: int,
        basetype: str,
        basetypelen: int,
    ) -> BaseSignal:
        ret = super().create_signal(id, name, compu_scale, compu_consts, bit_len, min_len, max_len, basetype, basetypelen)
        self.__can_signals[id] = ret
        return ret

    def create_pdu(self, id: str, short_name: str, byte_length: int, pdu_type: str, signal_instances: dict[int, BaseSignalInstance]) -> BasePDU:
        ret = super().create_pdu(id, short_name, byte_length, pdu_type, signal_instances)
        self.__can_pdus[id] = ret
        return ret

    def create_multiplex_pdu(
        self,
        id: str,
        short_name: str,
        byte_length: int,
        pdu_type: str,
        switch: BaseMultiplexPDUSwitch | None,
        seg_pos: list[BaseMultiplexPDUSegmentPosition],
        pdu_instances: dict[int, BaseAbstractPDU | None] | None,
        static_seg_pdu_combinations: list[tuple[list[BaseMultiplexPDUSegmentPosition], BasePDU]],
    ) -> BaseMultiplexPDU:
        ret = super().create_multiplex_pdu(id, short_name, byte_length, pdu_type, switch, seg_pos, pdu_instances, static_seg_pdu_combinations)
        self.__can_pdus[id] = ret
        # Sub-PDUs must NOT be written as standalone FLYNC files; their signal names clash
        # with the same names embedded inside the MultiplexedPDU's mux groups, causing the
        # FLYNC workspace loader's UniqueName registry to raise assertion errors.
        for sub_pdu in (pdu_instances or {}).values():
            if sub_pdu is not None:
                self.__mux_sub_pdu_ids.add(sub_pdu.id())
        for _, static_pdu in static_seg_pdu_combinations:
            self.__mux_sub_pdu_ids.add(static_pdu.id())
        return ret

    def create_frame(self, id: str, short_name: str, byte_length: int, frame_type: str, pdu_instances: dict[str, BasePDUInstance]) -> BaseFrame:
        ret = super().create_frame(id, short_name, byte_length, frame_type, pdu_instances)
        self.__can_frames[id] = ret
        return ret

    def create_frame_triggering_can(
        self, id: str, frame: BaseFrame, can_id: int, is_extended_id: bool = False, is_can_fd: bool = False
    ) -> BaseFrameTriggeringCAN:
        ret = super().create_frame_triggering_can(id, frame, can_id, is_extended_id=is_extended_id, is_can_fd=is_can_fd)
        self.__can_fts[id] = ret
        return ret

    def create_frame_triggering_flexray(
        self, id: str, frame: BaseFrame, slot_id: int, cycle_counter: int | None, base_cycle: int | None, cycle_repetition: int | None
    ) -> BaseFrameTriggeringFlexRay:
        ret = super().create_frame_triggering_flexray(id, frame, slot_id, cycle_counter, base_cycle, cycle_repetition)
        self.__fr_fts[id] = ret
        return ret

    def create_ethernet_pdu_instance(self, pdu_ref: str, header_id: int | None) -> BaseEthernetPDUInstance:
        ret = super().create_ethernet_pdu_instance(pdu_ref, header_id)
        self.__eth_pdu_insts[header_id] = ret
        return ret

    def create_interface(
        self,
        name: str,
        vlanid: int | None,
        ips: list[str],
        sockets: list[BaseSocket],
        input_frame_trigs: dict[str, BaseFrameTriggering],
        output_frame_trigs: dict[str, BaseFrameTriggering],
        fr_channel: int | None,
    ) -> BaseInterface:
        ret = super().create_interface(name, vlanid, ips, sockets, input_frame_trigs, output_frame_trigs, fr_channel)
        # Map frame triggering IDs → channel name so we can group frames by channel
        for ft in list((input_frame_trigs or {}).values()) + list((output_frame_trigs or {}).values()):
            self.__ft_to_channel[ft.id()] = name
            if isinstance(ft, BaseFrameTriggeringCAN) and ft.is_can() and ft.is_can_fd():
                self.__fd_buses.add(name)
        return ret

    def create_vlan(self, name: str, vlanid: int | None, prio: int | None) -> BaseVLAN:
        ret = super().create_vlan(name, vlanid, prio)
        if vlanid is not None and name:
            self.__base_vlan_name_to_id[name] = int(vlanid)
        return ret

    def create_switch_port(
        self, portid: str, ctrl: BaseController | None, port: BaseSwitchPort | None, default_vlan: int | None, vlans: list[BaseVLAN]
    ) -> BaseSwitchPort:
        ret = super().create_switch_port(portid, ctrl, port, default_vlan, vlans)
        ret._flync_default_vlan_ref = default_vlan  # type: ignore[attr-defined]
        return ret

    # -------------------------------------------------------------------------
    # Helpers for topology conversion
    # -------------------------------------------------------------------------

    @staticmethod
    def _safe_name(s: str | None) -> str:
        return re.sub(r"[^a-zA-Z0-9]", "_", s) if s else "unknown"

    def _get_default_vlan_id(self, base_switch_port: BaseSwitchPort) -> int:
        default_ref = getattr(base_switch_port, "_flync_default_vlan_ref", None)
        vlans = base_switch_port.vlans_objs()
        if default_ref:
            for vlan in vlans:
                if vlan.name() and vlan.name() in default_ref:
                    vlan_id_val = vlan.vlanid()
                    return int(vlan_id_val) if vlan_id_val is not None else 0
        ids = base_switch_port.vlans()
        return ids[0] if ids else 0

    def add_ipv4_address_config(self, ip: str, netmask: str) -> None:
        self.__ipv4_netmasks[ip] = netmask

    def get_ipv4_netmask(self, ip: str) -> str:
        return self.__ipv4_netmasks.get(str(ip), "255.255.255.0")

    def add_ipv6_address_config(self, ip: str, prefixlen: str) -> None:
        tmp = ipaddress.ip_address(ip).exploded
        self.__ipv6_prefix_lengths[tmp] = prefixlen

    def get_ipv6_prefix_length(self, ip: str) -> str:
        try:
            tmp = ipaddress.ip_address(ip).exploded
            return self.__ipv6_prefix_lengths.get(tmp, "")
        except ValueError:
            return ""

    def _next_mac(self) -> str:
        """Generate a unique locally-administered placeholder MAC address."""
        mac_int = 0x020000000000 | (self.__mac_counter & 0xFFFFFFFFFF)
        self.__mac_counter += 1
        hex_str = f"{mac_int:012x}"
        return ":".join(hex_str[i : i + 2] for i in range(0, 12, 2))

    def _socket_carrier_name(self, pdu_name: str, header_id: int) -> str:
        """Unique FLYNC PDU name carrying a socket PDU's network header ID."""
        return f"{pdu_name}__hdr{header_id:#x}"

    def _socket_pdu_deployments(self, fibex_socket: BaseSocket, send: bool) -> list[DeploymentUnion]:
        """Build FLYNC PDU Sender/Receiver deployments for a socket's attached PDUs.

        Returns one PDUSender (``send=True``) / PDUReceiver (``send=False``)
        deployment per outgoing/incoming Ethernet PDU, referencing a context
        carrier PDU that preserves the instance's network header ID.  The
        instances are recorded so the carrier ContainerPDUs can be generated
        later.  A PDU attached with different header IDs is kept as separate
        contexts, since a single header ID is not unique per PDU name.
        """
        deps: list[DeploymentUnion] = []
        insts = fibex_socket.outgoing_pdus() if send else fibex_socket.incoming_pdus()
        for inst in insts or []:
            self.__socket_pdu_insts.append(inst)
            pdu = inst.pdu()
            header_id = inst.header_id()
            if pdu is None or header_id is None:
                continue
            root = (
                PDUSender(pdu_ref=self._socket_carrier_name(pdu.name(), header_id))
                if send
                else PDUReceiver(pdu_ref=self._socket_carrier_name(pdu.name(), header_id))
            )
            deps.append(DeploymentUnion(root=root))
        return deps

    def _to_flync_socket(self, fibex_socket: BaseSocket) -> SocketTCP | SocketUDP | None:
        """Convert a FIBEX BaseSocket to a FLYNC SocketUDP/SocketTCP, or None if not supported."""
        if fibex_socket.is_multicast():
            # Multicast sockets use IPv4 multicast addresses; only UDP is valid.
            if not fibex_socket.is_ipv4():
                print(f"WARNING: Only IPv4 multicast sockets are supported! Address: {fibex_socket.ip()}")
                return None
            mcast_ip = ipaddress.IPv4Address(fibex_socket.ip())
            mcast_deployments: list[DeploymentUnion] = []
            for client in fibex_socket.serviceinstanceclients() or []:
                svc = client.service()
                try:
                    svc_receivers = [
                        r
                        for r in (fibex_socket.eventgroupreceivers() or [])
                        if r.serviceinstance().service().serviceid() == svc.serviceid() and r.serviceinstance().instanceid() == client.instanceid()
                    ]
                    receiver_eg_ids = {r.eventgroupid() for r in svc_receivers}
                    consumed_egs = [svc.eventgroups()[egid].name() for egid in sorted(receiver_eg_ids) if egid in svc.eventgroups()]
                    dep_consumer = SOMEIPServiceConsumer(
                        deployment_type="someip_consumer",
                        service=svc.serviceid(),
                        major_version=svc.majorversion(),
                        instance_id=client.instanceid(),
                        someip_sd_timings_profile="default",
                        consumed_eventgroups=consumed_egs,
                    )
                    mcast_deployments.append(DeploymentUnion(root=dep_consumer))
                except Exception as e:
                    print(f"WARNING: Could not create SOMEIPServiceConsumer for 0x{svc.serviceid():04x}: {type(e).__name__}: {e}")
            mcast_deployments.extend(self._socket_pdu_deployments(fibex_socket, send=True))
            mcast_deployments.extend(self._socket_pdu_deployments(fibex_socket, send=False))
            sock_name = str(fibex_socket.name()) if fibex_socket.name() is not None else "None"
            return SocketUDP(
                name=sock_name,
                endpoint_address=mcast_ip,
                protocol="udp",
                port_no=fibex_socket.portnumber(),
                deployments=mcast_deployments,
            )

        ip: ipaddress.IPv4Address | ipaddress.IPv6Address
        if fibex_socket.is_ipv4():
            ip = ipaddress.IPv4Address(fibex_socket.ip())
        elif fibex_socket.is_ipv6():
            ip = ipaddress.IPv6Address(fibex_socket.ip())
        else:
            print(f"WARNING: Only support sockets with IPv4 or IPv6 addresses! Address: {fibex_socket.ip()}")
            return None

        proto = str(fibex_socket.proto() or "udp").lower()

        deployments: list[DeploymentUnion] = []

        for instance in fibex_socket.instances() or []:
            svc = instance.service()
            try:
                svc_senders = [
                    eh
                    for eh in (fibex_socket.eventhandlers() or [])
                    if eh.serviceinstance().service().serviceid() == svc.serviceid() and eh.serviceinstance().instanceid() == instance.instanceid()
                ]
                all_eg_ids = set(svc.eventgroups().keys())
                sender_eg_ids = {s.eventgroupid() for s in svc_senders}
                if sender_eg_ids < all_eg_ids:
                    provided_egs = [svc.eventgroups()[egid].name() for egid in sorted(sender_eg_ids) if egid in svc.eventgroups()]
                else:
                    provided_egs = None
                dep_provider = SOMEIPServiceProvider(
                    deployment_type="someip_provider",
                    service=svc.serviceid(),
                    major_version=svc.majorversion(),
                    minor_version=svc.minorversion(),
                    instance_id=instance.instanceid(),
                    someip_sd_timings_profile="default",
                    provided_eventgroups=provided_egs,
                )
                deployments.append(DeploymentUnion(root=dep_provider))
            except Exception as e:
                print(f"WARNING: Could not create SOMEIPServiceProvider for 0x{svc.serviceid():04x}: {type(e).__name__}: {e}")

        for client in fibex_socket.serviceinstanceclients() or []:
            svc = client.service()
            try:
                svc_receivers = [
                    r
                    for r in (fibex_socket.eventgroupreceivers() or [])
                    if r.serviceinstance().service().serviceid() == svc.serviceid() and r.serviceinstance().instanceid() == client.instanceid()
                ]
                receiver_eg_ids = {r.eventgroupid() for r in svc_receivers}
                consumed_egs = [svc.eventgroups()[egid].name() for egid in sorted(receiver_eg_ids) if egid in svc.eventgroups()]
                dep_client = SOMEIPServiceConsumer(
                    deployment_type="someip_consumer",
                    service=svc.serviceid(),
                    major_version=svc.majorversion(),
                    instance_id=client.instanceid(),
                    someip_sd_timings_profile="default",
                    consumed_eventgroups=consumed_egs,
                )
                deployments.append(DeploymentUnion(root=dep_client))
            except Exception as e:
                print(f"WARNING: Could not create SOMEIPServiceConsumer for 0x{svc.serviceid():04x}: {type(e).__name__}: {e}")

        deployments.extend(self._socket_pdu_deployments(fibex_socket, send=True))
        deployments.extend(self._socket_pdu_deployments(fibex_socket, send=False))

        sock_name = str(fibex_socket.name()) if fibex_socket.name() is not None else "None"
        if proto == "tcp":
            return SocketTCP(
                name=sock_name,
                endpoint_address=ip,
                protocol="tcp",
                port_no=fibex_socket.portnumber(),
                deployments=deployments,
                tcp_profile=self.__flync_tcp_profile.tcp_profile_id,
            )
        return SocketUDP(
            name=sock_name,
            endpoint_address=ip,
            protocol="udp",
            port_no=fibex_socket.portnumber(),
            deployments=deployments,
        )

    def create_flync_ecus(self) -> None:
        """Convert FIBEX ECU/switch topology into FLYNC ECU objects."""
        self._create_flync_ecus_impl()

    def _create_flync_ecus_impl(self) -> None:
        # cpu_port_ctrl_name_map[(ecu_name, port_id)] = ctrl_name
        # Populated in Step 2; used in Step 3 to create SwitchPortToControllerInterface.
        cpu_port_ctrl_name_map: dict[tuple[str, str], str] = {}

        # ------------------------------------------------------------------
        # Step 1: Collect external connections and assign MDI roles
        # Each entry: (sw_ecu_name, sw_port_id, peer_ecu_name, peer_port_id)
        # The issue is that we do know the role and have to set something.
        # ------------------------------------------------------------------
        # role_map[(ecu_name, port_id)] = "master" | "slave"
        role_map: dict[tuple[str, str], str] = {}
        # ext_connections: list of (ecu1_name, port1_id, ecu2_name, port2_id)
        ext_connections: list[tuple[str, str, str, str]] = []
        # intra_ecu_swsw_pairs: list of (ecu_name, port1_id, sw1_name, port2_id, sw2_name)
        # for switch-to-switch connections that stay within a single ECU. Emitted
        # in Step 3b as SwitchPortToSwitchPort (FLYNC "switch_to_switch_same_ecu").
        intra_ecu_swsw_pairs: list[tuple[str, str, str, str, str]] = []
        # intra_ecu_swsw_mii_mode[(ecu_name, port_id)] = "mac" | "phy"
        # FLYNC requires complementary MII modes on the two endpoints.
        intra_ecu_swsw_mii_mode: dict[tuple[str, str], Literal["mac", "phy"]] = {}
        seen_pairs: set[frozenset[tuple[str, str]]] = set()

        for ecu_name, base_ecu in sorted(self.base_ecus().items()):
            for base_switch in base_ecu.switches():
                for base_port in base_switch.ports():
                    peer_port = base_port.connected_to_port()
                    peer_ctrl = base_port.connected_to_ecu_ctrl()

                    if peer_port is not None:
                        # Switch-to-switch connection
                        peer_switch = peer_port.switch()
                        assert peer_switch is not None
                        peer_ecu = peer_switch.ecu()
                        if peer_ecu is None:
                            continue
                        peer_ecu_name = peer_ecu.name()
                        own_port_id = base_port.portid(gen_name=g_gen_portid)
                        peer_port_id = peer_port.portid(gen_name=g_gen_portid)
                        pair = frozenset({(ecu_name, own_port_id), (peer_ecu_name, peer_port_id)})
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)

                        if peer_ecu_name == ecu_name:
                            # Intra-ECU switch-to-switch: model as SwitchPortToSwitchPort
                            # (no ECUPort hops, no system-topology entry).
                            intra_ecu_swsw_pairs.append(
                                (
                                    ecu_name,
                                    own_port_id,
                                    self._safe_name(base_switch.name()),
                                    peer_port_id,
                                    self._safe_name(peer_switch.name()),
                                )
                            )
                            # FLYNC requires both endpoints of a SwitchPortToSwitchPort to
                            # carry an MII config with complementary mac/phy modes. Pick
                            # mac for the first port we see and phy for its peer.
                            intra_ecu_swsw_mii_mode[(ecu_name, own_port_id)] = "mac"
                            intra_ecu_swsw_mii_mode[(ecu_name, peer_port_id)] = "phy"
                            continue

                        # Cross-ECU switch-to-switch: synthesize ECUPorts on each side.
                        # Assign roles via heuristics: alphabetically smaller ECU name is master
                        if ecu_name <= peer_ecu_name:
                            role_map[(ecu_name, own_port_id)] = "master"
                            role_map[(peer_ecu_name, peer_port_id)] = "slave"
                        else:
                            role_map[(ecu_name, own_port_id)] = "slave"
                            role_map[(peer_ecu_name, peer_port_id)] = "master"
                        ext_connections.append((ecu_name, own_port_id, peer_ecu_name, peer_port_id))

                    elif peer_ctrl is not None:
                        peer_ctrl_ecu = peer_ctrl.ecu()
                        if peer_ctrl_ecu is None:
                            print(f"WARNING: Switch port {base_port.portid()} connects to None! Skipping!")
                            continue
                        if peer_ctrl_ecu.name() == ecu_name:
                            # Self-loop: a switch port connects back to a controller on
                            # the same ECU. FLYNC's internal-topology model does not yet
                            # express this case, so skip the connection.
                            continue
                        # Switch-to-endpoint ECU: use a per-controller key so that
                        # two switch ports connecting to two different controllers of
                        # the same endpoint ECU each get their own ECUPort.
                        peer_ecu_name = peer_ctrl_ecu.name()
                        peer_port_key = f"_port_{peer_ctrl.name()}"
                        pair = frozenset({(ecu_name, base_port.portid(gen_name=g_gen_portid)), (peer_ecu_name, peer_port_key)})
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)
                        role_map[(ecu_name, base_port.portid(gen_name=g_gen_portid))] = "master"
                        role_map[(peer_ecu_name, peer_port_key)] = "slave"
                        ext_connections.append((ecu_name, base_port.portid(gen_name=g_gen_portid), peer_ecu_name, peer_port_key))

        # ------------------------------------------------------------------
        # Step 2: Build FLYNC SwitchPorts, VLANEntries, and Switches per ECU
        # ------------------------------------------------------------------
        # flync_switches_per_ecu[ecu_name] = [FLYNCSwitch, ...]
        flync_switches_per_ecu: dict[str, list[FLYNCSwitch]] = {}
        # flync_swport_name_map[(ecu_name, sw_name_safe, base_port_id)] = flync_sw_port_name
        flync_swport_name_map: dict[tuple[str, str, str], str] = {}
        # flync_ecuport_name_map[(ecu_name, base_port_id)] = flync_ecu_port_name
        flync_ecuport_name_map: dict[tuple[str, str], str] = {}

        for ecu_name, base_ecu in sorted(self.base_ecus().items()):
            flync_sw_list: list[FLYNCSwitch] = []
            for base_switch in base_ecu.switches():
                sw_name = self._safe_name(base_switch.name())

                flync_sw_ports: list[FLYNCSwitchPort] = []
                # vlan_id -> {name, priority, [port_names]}
                vlan_groups: dict[int, dict[str, Any]] = {}

                for i, base_port in enumerate(base_switch.ports()):
                    port_id = base_port.portid(gen_name=g_gen_portid)
                    sp_name = self._safe_name(port_id)
                    flync_swport_name_map[(ecu_name, sw_name, port_id)] = sp_name
                    default_vid = self._get_default_vlan_id(base_port)

                    # Identify CPU/management ports: switch port connects to the
                    # ECU's own controller (not an external ECU's controller).
                    local_ctrl = base_port.connected_to_ecu_ctrl()
                    local_ctrl_ecu = local_ctrl.ecu() if local_ctrl is not None else None
                    is_cpu_port = local_ctrl is not None and local_ctrl_ecu is not None and local_ctrl_ecu.name() == ecu_name
                    if is_cpu_port:
                        assert local_ctrl is not None
                        cpu_port_ctrl_name_map[(ecu_name, port_id)] = local_ctrl.name()

                    # CPU port → RGMII MAC-side. Intra-ECU sw-to-sw port →
                    # complementary RGMII mac/phy (assigned in Step 1). External
                    # switch ports (going through ECUPorts) have no MII config.
                    swsw_mii_mode = intra_ecu_swsw_mii_mode.get((ecu_name, port_id))
                    if is_cpu_port:
                        sp_mii_config = RGMII(type="rgmii", mode="mac", speed=1000)
                    elif swsw_mii_mode is not None:
                        sp_mii_config = RGMII(type="rgmii", mode=swsw_mii_mode, speed=1000)
                    else:
                        sp_mii_config = None

                    sp = FLYNCSwitchPort(
                        name=sp_name,
                        silicon_port_no=i,
                        default_vlan_id=default_vid,
                        mii_config=sp_mii_config,
                    )
                    flync_sw_ports.append(sp)

                    # Aggregate VLAN memberships
                    for vlan_obj in base_port.vlans_objs():
                        vlan_id_val = vlan_obj.vlanid()
                        vid = int(vlan_id_val) if vlan_id_val is not None else 0
                        prio_val = vlan_obj.priority()
                        prio = int(prio_val) if prio_val is not None else 0
                        vlan_name = vlan_obj.name() or f"VLAN{vid}"
                        if vid not in vlan_groups:
                            vlan_groups[vid] = {"name": vlan_name, "priority": prio, "ports": []}
                        vlan_groups[vid]["ports"].append(sp_name)

                vlan_entries = [
                    VLANEntry(
                        name=info["name"],
                        id=vid,
                        default_priority=info["priority"],
                        ports=info["ports"],
                    )
                    for vid, info in sorted(vlan_groups.items())
                ]

                meta = self.embedded_metadata(self._safe_name(ecu_name))
                switch_config = FLYNCSwitchConfig(
                    ports=flync_sw_ports,
                    vlans=vlan_entries,
                    meta=meta,
                )
                flync_switch = FLYNCSwitch(
                    name=sw_name,
                    switch_config=switch_config,
                )
                flync_sw_list.append(flync_switch)

            flync_switches_per_ecu[ecu_name] = flync_sw_list

        # ------------------------------------------------------------------
        # Step 3: Build ECUPorts, InternalTopology, Controllers, ECUs
        #
        # Controllers are built FIRST so ControllerInterface objects are in
        # ControllerInterface.INSTANCES before SwitchPortToControllerInterface /
        # ECUPortToControllerInterface connections are validated.
        # ------------------------------------------------------------------
        int_conn_id = 0
        for ecu_name, base_ecu in sorted(self.__base_ecus.items()):
            ecu_ports: list[EthernetPort] = []
            can_ports: list[CANPort] = []
            flexray_ports: list[FlexRayPort] = []
            internal_connections: list[InternalConnectionUnion] = []
            has_switches = bool(base_ecu.switches())

            # Step 3a: Build FLYNC controllers first.
            # ctrl_iface_map[fibex_ctrl_name] = iface_name  (only for ctrlrs with interfaces)
            fibex_controllers = base_ecu.controllers()
            flync_controllers: list[Controller] = []
            ctrl_iface_map: dict[str, str] = {}

            # Identify which controllers own a CPU/management switch port for this ECU.
            cpu_ctrl_names = {ctrl_name for (e_name, _port_id), ctrl_name in cpu_port_ctrl_name_map.items() if e_name == ecu_name}

            for fibex_ctrl in sorted(fibex_controllers, key=lambda c: c.name()):
                eth_interfaces: list[EthernetInterface] = []
                fibex_ifaces = fibex_ctrl.interfaces()

                if fibex_ifaces:
                    virt_ifaces: list[VirtualControllerInterface] = []
                    ctrl_vlan_sockets: dict[int | None, list[SocketTCP | SocketUDP]] = {}  # vlan_id -> [sockets] for this controller
                    for fibex_iface in sorted(fibex_ifaces, key=lambda i: i.vlanid()):
                        addresses: list[IPv4AddressEndpoint | IPv6AddressEndpoint] = []
                        multicast_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address | FLYNCMacAddress] = []
                        for ip_str in fibex_iface.ips():
                            try:
                                ip_obj = ipaddress.ip_address(ip_str)
                            except ValueError:
                                continue
                            if ip_obj.version == 4:
                                ip_addr4 = ipaddress.IPv4Address(ip_str)
                                if ip_addr4.is_multicast:
                                    multicast_ips.append(ip_addr4)
                                else:
                                    netmask_str = self.get_ipv4_netmask(str(ip_str))
                                    try:
                                        netmask_addr = ipaddress.IPv4Address(netmask_str)
                                    except (ipaddress.AddressValueError, ValueError) as e:
                                        print(f"WARNING: Invalid IPv4 netmask {netmask_str!r} for {ip_str}: {e}; falling back to 255.255.255.0")
                                        netmask_addr = ipaddress.IPv4Address("255.255.255.0")
                                    addresses.append(
                                        IPv4AddressEndpoint(
                                            address=ip_addr4,
                                            ipv4netmask=netmask_addr,
                                        )
                                    )
                            elif ip_obj.version == 6:
                                ip_addr6 = ipaddress.IPv6Address(ip_str)
                                if ip_addr6.is_multicast:
                                    multicast_ips.append(ip_addr6)
                                else:
                                    prefix_len = self.get_ipv6_prefix_length(str(ip_str))
                                    try:
                                        ipv6prefix = int(prefix_len) if prefix_len else 128
                                    except (TypeError, ValueError) as e:
                                        print(f"WARNING: Invalid IPv6 prefix length {prefix_len!r} for {ip_str}: {e}; falling back to 128")
                                        ipv6prefix = 128
                                    addresses.append(
                                        IPv6AddressEndpoint(
                                            address=ip_addr6,
                                            ipv6prefix=ipv6prefix,
                                        )
                                    )

                        # Collect sockets for this controller grouped by VLAN ID
                        vlan_id = fibex_iface.vlanid()
                        for fibex_sock in fibex_iface.sockets():
                            flync_sock = self._to_flync_socket(fibex_sock)
                            if flync_sock is not None:
                                ctrl_vlan_sockets.setdefault(vlan_id, []).append(flync_sock)

                        # Skip Ethernet VirtualControllerInterface for CAN-only interfaces
                        # (identified by having CAN frame triggerings — handled via can_interfaces).
                        has_can_fts = any(
                            (ft.is_can() or ft.is_flexray())
                            for fts in [
                                fibex_iface.frame_triggerings_out().values(),
                                fibex_iface.frame_triggerings_in().values(),
                            ]
                            for ft in fts
                        )
                        if not has_can_fts:
                            virt_ifaces.append(
                                VirtualControllerInterface(
                                    name=fibex_iface.vlanname() or f"vlan{fibex_iface.vlanid()}",
                                    vlanid=fibex_iface.vlanid(),
                                    addresses=addresses,
                                    multicast=multicast_ips,
                                )
                            )

                    if virt_ifaces:
                        iface_name = f"{self._safe_name(ecu_name)}_{self._safe_name(fibex_ctrl.name())}_iface"
                        ctrl_iface_map[fibex_ctrl.name()] = iface_name
                        # CPU port controller gets RGMII PHY-side MII config so the
                        # SwitchPortToControllerInterface compulsory MII check passes.
                        is_cpu_ctrl = fibex_ctrl.name() in cpu_ctrl_names
                        ctrl_iface = EthernetInterfaceConfig(
                            mac_address=cast(Any, self._next_mac()),
                            mii_config=RGMII(type="rgmii", mode="phy", speed=1000) if is_cpu_ctrl else None,
                            virtual_interfaces=virt_ifaces,
                        )

                        # Sort sockets by name for deterministic output
                        for vid_key in ctrl_vlan_sockets:
                            ctrl_vlan_sockets[vid_key].sort(key=lambda s: s.name)
                        iface_socket_containers = [
                            SocketContainer(
                                name=f"{self._safe_name(ecu_name)}_vlan{vlan_id if vlan_id is not None else 0}",
                                vlan_id=vlan_id,
                                sockets=sockets_list,
                            )
                            for vlan_id, sockets_list in sorted(
                                ctrl_vlan_sockets.items(),
                                key=lambda item: item[0] if item[0] is not None else -1,
                            )
                        ]

                        eth_interfaces.append(
                            EthernetInterface(
                                name=iface_name,
                                interface_config=ctrl_iface,
                                sockets=iface_socket_containers,
                            )
                        )

                # Sort ethernet interfaces by interface name for deterministic output
                eth_interfaces.sort(key=lambda ei: ei.interface_config.name or "")

                # Build CAN interfaces for this controller from its FIBEX frame triggerings
                can_iface_frames: dict[str, dict[str, set[tuple[int, bool]]]] = (
                    {}
                )  # bus_ref → {"sender": set, "receiver": set} of (can_id, is_extended)
                for fibex_iface in fibex_ctrl.interfaces():
                    for ft in fibex_iface.frame_triggerings_out().values():
                        if isinstance(ft, BaseFrameTriggeringCAN) and ft.is_can() and ft.frame() is not None:
                            ch = self.__ft_to_channel.get(ft.id())
                            if ch:
                                can_iface_frames.setdefault(ch, {"sender": set(), "receiver": set()})["sender"].add(
                                    (ft.can_id(), ft.is_extended_id())
                                )
                    for ft in fibex_iface.frame_triggerings_in().values():
                        if isinstance(ft, BaseFrameTriggeringCAN) and ft.is_can() and ft.frame() is not None:
                            ch = self.__ft_to_channel.get(ft.id())
                            if ch:
                                can_iface_frames.setdefault(ch, {"sender": set(), "receiver": set()})["receiver"].add(
                                    (ft.can_id(), ft.is_extended_id())
                                )
                can_interfaces: list[CANInterface] = []
                for bus_ref, fdata in sorted(can_iface_frames.items()):
                    # One CAN port + interface per (controller, bus); the port is wired to the bus via can_topology.
                    suffix = self._safe_name(bus_ref)
                    iface_name = f"{fibex_ctrl.name()}_{suffix}"
                    port_name = f"{self._safe_name(ecu_name)}_{self._safe_name(fibex_ctrl.name())}_{suffix}_can_port"
                    can_ports.append(CANPort(name=port_name, transceiver=self._can_transceiver(bus_ref)))
                    can_interfaces.append(
                        CANInterface(
                            name=iface_name,
                            sender_frames=[
                                CANFrameRef(frame_ref=cid, id_format="extended_29bit" if ext else "standard_11bit")
                                for cid, ext in sorted(fdata["sender"])
                            ],
                            receiver_frames=[
                                CANFrameRef(frame_ref=cid, id_format="extended_29bit" if ext else "standard_11bit")
                                for cid, ext in sorted(fdata["receiver"])
                            ],
                        )
                    )
                    internal_connections.append(
                        InternalConnectionUnion(
                            root=ECUPortToControllerInterface(
                                type="ecu_port_to_controller_interface",
                                id=f"int_conn_{int_conn_id}",
                                ecu_port=port_name,
                                controller_interface=iface_name,
                            )
                        )
                    )
                    int_conn_id += 1
                    self.__flync_can_bus_ports.setdefault(bus_ref, []).append(port_name)

                # FlexRay: one FlexRayInterface per controller, one FlexRayPort per physical channel (A/B).
                flexray_interfaces: list[FlexRayInterface] = []
                fr_layout = self._flexray_layout()
                fr_ifaces = [i for i in fibex_ctrl.interfaces() if self._is_flexray_iface(i) and i.vlanname() in fr_layout["cluster_of_channel"]]
                if fr_ifaces:
                    fr_cluster = fr_layout["cluster_of_channel"][fr_ifaces[0].vlanname()]
                    fr_iface_name = f"{fibex_ctrl.name()}_flexray"
                    fr_ctrl_phys: set[str] = set()
                    fr_port_names: list[str] = []
                    for fibex_iface in sorted(fr_ifaces, key=lambda i: i.vlanname()):
                        phys_ch = fr_layout["phys"][fibex_iface.vlanname()]
                        if phys_ch in fr_ctrl_phys:
                            print(f"WARNING: Controller {fibex_ctrl.name()} has several FlexRay interfaces on channel {phys_ch}; ignoring {fibex_iface.vlanname()}")
                            continue
                        fr_ctrl_phys.add(phys_ch)
                        fr_port = f"{self._safe_name(ecu_name)}_{self._safe_name(fibex_ctrl.name())}_{phys_ch}_flexray_port"
                        fr_port_names.append(fr_port)
                        flexray_ports.append(FlexRayPort(name=fr_port, channel=FlexRayChannelName(phys_ch)))
                    if not self.__fr_built_placements:
                        # Which FlexRay timings can be built is needed here, before the channel config (with PDUs) is created.
                        self._build_flexray_clusters({})
                    built = self.__fr_built_placements.get(fr_cluster, {})
                    # A FLYNC FlexRayFrameRef names one placement (slot, base cycle, repetition, channel) of the cluster schedule,
                    # so the controller references exactly the timings its FIBEX frame triggerings use, not whole frames.
                    refs: dict[str, set[tuple[str, int, int, int]]] = {"out": set(), "in": set()}
                    for fibex_iface in fr_ifaces:
                        for direction, fts in (("out", fibex_iface.frame_triggerings_out()), ("in", fibex_iface.frame_triggerings_in())):
                            for ft in fts.values():
                                bf = ft.frame()
                                entry = fr_layout["frames"][fr_cluster].get(bf.id()) if bf is not None else None
                                timing_key = self._flexray_timing_key(ft)
                                if entry is not None and timing_key is not None and (entry["name"], *timing_key) in built:
                                    refs[direction].add((entry["name"], *timing_key))

                    def _timing_phys(channel: FlexRayFrameChannel) -> set[str]:
                        return {"A", "B"} if channel == FlexRayFrameChannel.AB else {channel.value}

                    senders = self.__fr_senders.setdefault(fr_cluster, {})
                    sender_refs: list[FlexRayFrameRef] = []
                    receiver_refs: list[FlexRayFrameRef] = []
                    for direction in ("out", "in"):
                        for fname, slot, base, rep in sorted(refs[direction]):
                            channel = built[(fname, slot, base, rep)]
                            ref = FlexRayFrameRef(slot_id=slot, base_cycle=base, cycle_repetition=cast(Any, rep), channel=channel)
                            placement = f"{fname} (slot {slot}, base cycle {base}, repetition {rep}, channel {channel.value})"
                            if direction == "in":
                                if _timing_phys(channel) & fr_ctrl_phys:
                                    receiver_refs.append(ref)
                            elif not _timing_phys(channel) <= fr_ctrl_phys:
                                print(f"WARNING: FlexRay {fibex_ctrl.name()} sends {placement} on channels it is not attached to; dropping sender reference")
                            elif senders.setdefault(ref.key, fibex_ctrl.name()) != fibex_ctrl.name():
                                print(f"WARNING: FlexRay {placement} has several senders; keeping {senders[ref.key]}, dropping {fibex_ctrl.name()}")
                            else:
                                sender_refs.append(ref)
                    flexray_interfaces.append(
                        FlexRayInterface(
                            name=fr_iface_name,
                            sender_frames=sender_refs,
                            receiver_frames=receiver_refs,
                        )
                    )
                    for fr_port in fr_port_names:
                        internal_connections.append(
                            InternalConnectionUnion(
                                root=ECUPortToControllerInterface(
                                    type="ecu_port_to_controller_interface",
                                    id=f"int_conn_{int_conn_id}",
                                    ecu_port=fr_port,
                                    controller_interface=fr_iface_name,
                                )
                            )
                        )
                        int_conn_id += 1
                        self.__flync_fr_cluster_ports.setdefault(fr_cluster, []).append(fr_port)

                flync_controllers.append(
                    Controller(
                        name=fibex_ctrl.name(),
                        ethernet_interfaces=eth_interfaces,
                        can_interfaces=can_interfaces if can_interfaces else None,
                        flexray_interfaces=flexray_interfaces if flexray_interfaces else None,
                        controller_metadata=self.embedded_metadata(self._safe_name(ecu_name)),
                    )
                )

            if not flync_controllers:
                ctrl_name = f"{self._safe_name(ecu_name)}_ctrl"
                flync_controllers.append(
                    Controller(
                        name=ctrl_name,
                        ethernet_interfaces=[],
                        controller_metadata=self.embedded_metadata(self._safe_name(ecu_name)),
                    )
                )

            # Step 3b: Build ECU ports and internal topology connections.
            if has_switches:
                # External switch ports → ECUPort + ECUPortToSwitchPort
                for base_switch in base_ecu.switches():
                    sw_name = self._safe_name(base_switch.name())
                    for base_port in base_switch.ports():
                        port_id = base_port.portid(gen_name=g_gen_portid)
                        role = role_map.get((ecu_name, port_id))

                        if role is not None:
                            # External switch port: physical connector + topology link
                            ep_name = f"{self._safe_name(ecu_name)}_{sw_name}_{self._safe_name(port_id)}_ep"
                            flync_ecuport_name_map[(ecu_name, port_id)] = ep_name

                            ep = EthernetPort(name=ep_name, mdi_config=BASET1(mode="base_t1", role=cast(Literal["master", "slave"], role)))
                            ecu_ports.append(ep)

                            sp_name = flync_swport_name_map[(ecu_name, sw_name, port_id)]
                            conn_sw_port = ECUPortToSwitchPort(
                                type="ecu_port_to_switch_port",
                                id=f"int_conn_{int_conn_id}",
                                ecu_port=ep_name,
                                switch_port=sp_name,
                            )
                            internal_connections.append(InternalConnectionUnion(root=conn_sw_port))
                            int_conn_id += 1
                        else:
                            # CPU/management port → SwitchPortToControllerInterface
                            ctrl_name_for_port = cpu_port_ctrl_name_map.get((ecu_name, port_id))
                            if ctrl_name_for_port is not None:
                                ctrl_iface_name = ctrl_iface_map.get(ctrl_name_for_port)
                                if ctrl_iface_name is not None:
                                    sp_name = flync_swport_name_map[(ecu_name, sw_name, port_id)]
                                    conn_sw_ctrl = SwitchPortToControllerInterface(
                                        type="switch_port_to_controller_interface",
                                        id=f"int_conn_{int_conn_id}",
                                        switch_port=sp_name,
                                        controller_interface=ctrl_iface_name,
                                    )
                                    internal_connections.append(InternalConnectionUnion(root=conn_sw_ctrl))
                                    int_conn_id += 1

                # Intra-ECU switch-to-switch links → SwitchPortToSwitchPort
                # (collected in Step 1 as intra_ecu_swsw_pairs).
                for ecn, port1_id, sw1_name, port2_id, sw2_name in intra_ecu_swsw_pairs:
                    if ecn != ecu_name:
                        continue
                    sp1_name = flync_swport_name_map.get((ecu_name, sw1_name, port1_id))
                    sp2_name = flync_swport_name_map.get((ecu_name, sw2_name, port2_id))
                    if sp1_name is None or sp2_name is None:
                        continue
                    conn_swsw = SwitchPortToSwitchPort(
                        type="switch_to_switch_same_ecu",
                        id=f"int_conn_{int_conn_id}",
                        switch_port=sp1_name,
                        switch=sw1_name,
                        switch2_port=sp2_name,
                        switch2=sw2_name,
                    )
                    internal_connections.append(InternalConnectionUnion(root=conn_swsw))
                    int_conn_id += 1

                # Corner case "incoherent modeling":
                # A switch ECU's controller may also connect directly to another ECU's switch
                # (i.e. the ECU appears as an endpoint from the other ECU's perspective).
                # Create one ECUPort per such controller connection with an
                # ECUPortToControllerInterface so the parser can resolve it unambiguously.
                for (ecn, port_key), endpoint_role in role_map.items():
                    if ecn != ecu_name or not port_key.startswith("_port_"):
                        continue
                    ctrl_name_key = port_key.removeprefix("_port_")
                    ep_name = f"{self._safe_name(ecu_name)}_{self._safe_name(ctrl_name_key)}_port"
                    ep = EthernetPort(name=ep_name, mdi_config=BASET1(mode="base_t1", role=cast(Literal["master", "slave"], endpoint_role)))
                    ecu_ports.append(ep)
                    iface_name_cc = ctrl_iface_map.get(ctrl_name_key)
                    if iface_name_cc is not None:
                        conn_ecu_ctrl = ECUPortToControllerInterface(
                            type="ecu_port_to_controller_interface",
                            id=f"int_conn_{int_conn_id}",
                            ecu_port=ep_name,
                            controller_interface=iface_name_cc,
                        )
                        internal_connections.append(InternalConnectionUnion(root=conn_ecu_ctrl))
                        int_conn_id += 1
            else:
                # Endpoint ECU: one ECUPort per controller connection
                # (each connecting switch port gets its own ECUPort so the parser can
                # tell exactly which controller a given switch port leads to).
                endpoint_entries = {
                    port_key: role for (ecn, port_key), role in role_map.items() if ecn == ecu_name and port_key.startswith("_port_")
                }
                if not endpoint_entries and ctrl_iface_map:
                    # Fallback: single anonymous port (no switch connection info).
                    # Only for ECUs with Ethernet interfaces; CAN/FlexRay-only ECUs need no Ethernet port.
                    endpoint_entries = {"_port_": role_map.get((ecu_name, "_port_"), "slave")}

                for port_key, role in endpoint_entries.items():
                    ctrl_name_key = port_key.removeprefix("_port_")
                    if ctrl_name_key:
                        ep_name = f"{self._safe_name(ecu_name)}_{self._safe_name(ctrl_name_key)}_port"
                    else:
                        ep_name = f"{self._safe_name(ecu_name)}_port"
                    ep = EthernetPort(name=ep_name, mdi_config=BASET1(mode="base_t1", role=cast(Literal["master", "slave"], role)))
                    ecu_ports.append(ep)

                    iface_name_ep = ctrl_iface_map.get(ctrl_name_key) if ctrl_name_key else None
                    if iface_name_ep is not None:
                        conn_ecu_ctrl_ep = ECUPortToControllerInterface(
                            type="ecu_port_to_controller_interface",
                            id=f"int_conn_{int_conn_id}",
                            ecu_port=ep_name,
                            controller_interface=iface_name_ep,
                        )
                        internal_connections.append(InternalConnectionUnion(root=conn_ecu_ctrl_ep))
                        int_conn_id += 1
                    else:
                        # Controller has no virtual interfaces: connect all known interfaces
                        for other_iface_name in ctrl_iface_map.values():
                            conn_ecu_ctrl_all = ECUPortToControllerInterface(
                                type="ecu_port_to_controller_interface",
                                id=f"int_conn_{int_conn_id}",
                                ecu_port=ep_name,
                                controller_interface=other_iface_name,
                            )
                            internal_connections.append(InternalConnectionUnion(root=conn_ecu_ctrl_all))
                            int_conn_id += 1

            topology = InternalTopology(connections=internal_connections)
            flync_ecu = ECU(
                name=ecu_name,
                ethernet_ports=ecu_ports or None,
                can_ports=can_ports,
                flexray_ports=flexray_ports,
                controllers=flync_controllers,
                switches=flync_switches_per_ecu.get(ecu_name, []),
                topology=topology,
                ecu_metadata=self.ecu_metadata(),
            )
            self.__flync_ecus.append(flync_ecu)

        # ------------------------------------------------------------------
        # Step 4: External Connections (after all ECUPorts are in INSTANCES)
        # ------------------------------------------------------------------
        for i, (ecu1_name, port1_id, ecu2_name, port2_id) in enumerate(ext_connections):
            if port1_id.startswith("_port_"):
                ctrl_name_key = port1_id[len("_port_") :]
                ep1_name = (
                    f"{self._safe_name(ecu1_name)}_{self._safe_name(ctrl_name_key)}_port" if ctrl_name_key else f"{self._safe_name(ecu1_name)}_port"
                )
            else:
                ep1_name = flync_ecuport_name_map.get((ecu1_name, port1_id), f"{self._safe_name(ecu1_name)}_{self._safe_name(port1_id)}_ep")
            if port2_id.startswith("_port_"):
                ctrl_name_key = port2_id[len("_port_") :]
                ep2_name = (
                    f"{self._safe_name(ecu2_name)}_{self._safe_name(ctrl_name_key)}_port" if ctrl_name_key else f"{self._safe_name(ecu2_name)}_port"
                )
            else:
                ep2_name = flync_ecuport_name_map.get((ecu2_name, port2_id), f"{self._safe_name(ecu2_name)}_{self._safe_name(port2_id)}_ep")

            conn = EthernetPointToPointConnection(
                id=f"ext_conn_{i}",
                ecu1_port=ep1_name,
                ecu2_port=ep2_name,
            )
            self.__flync_connections.append(conn)

    # Helper function to convert internal parameter type to FLYNC type
    def to_flync_base_datatype(self, datatype: Any, name: str) -> Boolean | Ints | Floats | None:
        dt = datatype.datatype()

        if datatype.bitlength_basetype() != datatype.bitlength_encoded_type():
            print(f"WARNING: Not supporting shortened datatypes! {name=}")

        endian: Literal["BE", "LE"] = "BE" if datatype.bigendian() else "LE"

        match dt:
            case "A_UINT8":
                # Unfortunately, FIBEX does not model BOOLEAN so we need a heuristic
                if datatype.name().upper() in ("BOOLEAN", "BOOL"):
                    return Boolean(name=datatype.name(), type="boolean")  # type: ignore[call-arg]
                return UInt8(name=datatype.name(), type="uint8", endianness="BE", signed=False, bit_size=8)
            case "A_UINT16":
                return UInt16(name=datatype.name(), type="uint16", endianness=endian, signed=False, bit_size=16)
            case "A_UINT32":
                return UInt32(name=datatype.name(), type="uint32", endianness=endian, signed=False, bit_size=32)
            case "A_UINT64":
                return UInt64(name=datatype.name(), type="uint64", endianness=endian, signed=False, bit_size=64)
            case "A_INT8":
                return Int8(name=datatype.name(), type="int8", endianness="BE", signed=True, bit_size=8)
            case "A_INT16":
                return Int16(name=datatype.name(), type="int16", endianness=endian, signed=True, bit_size=16)
            case "A_INT32":
                return Int32(name=datatype.name(), type="int32", endianness=endian, signed=True, bit_size=32)
            case "A_INT64":
                return Int64(name=datatype.name(), type="int64", endianness=endian, signed=True, bit_size=64)
            case "A_FLOAT32":
                return Float32(name=datatype.name(), type="float32", endianness=endian, signed=True, bit_size=32)
            case "A_FLOAT64":
                return Float64(name=datatype.name(), type="float64", endianness=endian, signed=True, bit_size=64)

        print(f"WARNING: Unsupported Base Datatype {dt=}")
        return None

    def to_flync_parameter(self, param: Any, name_override: str | None = None) -> SOMEIPParameter | None:
        if isinstance(param, SOMEIPParameterTypedef):
            tmp = self.__param_typedefs_children.setdefault(param.globalid(), cast(SOMEIPParameter, self.to_flync_parameter(param.child())))
            effective_name = name_override if name_override is not None else param.name()
            return SOMEIPParameter(
                name=effective_name,
                datatype=Typedef(name=param.name(), type="typedef", datatyperef=tmp.datatype),  # type: ignore[call-arg]
            )

        if isinstance(param, SOMEIPBaseParameter):
            datatype = param.datatype()
            description = param.desc() or ""
        else:
            datatype = param
            description = ""

        name = name_override if name_override is not None else param.name()

        if isinstance(datatype, SOMEIPBaseParameterTypedef):
            child = datatype.child()
            tmp_ref = self.to_flync_parameter(child)
            if tmp_ref is None:
                return None
            # TODO: This should be a ref to the datatype and not a copy of the datatype!!!
            return SOMEIPParameter(
                name=name,
                description=description,
                datatype=Typedef(name=datatype.name(), type="typedef", datatyperef=tmp_ref.datatype),  # type: ignore[call-arg]
            )

        elif isinstance(datatype, SOMEIPBaseParameterBasetype):
            return SOMEIPParameter(name=name, description=description, datatype=cast(AllTypes, self.to_flync_base_datatype(datatype, name)))

        elif isinstance(datatype, SOMEIPBaseParameterEnumeration):
            child_dt = datatype.child()
            dt = self.to_flync_base_datatype(child_dt, cast(Any, child_dt).name())
            if dt is None:
                print(f"WARNING: Not supporting enumerations with unknown basetype! {name=}")
                return None
            endian = dt.endianness

            entries: list[EnumEntry] = list()
            for item in datatype.items():
                descr = "" if item.desc() is None else str(item.desc())
                entries.append(EnumEntry(name=item.name(), value=item.value(), description=descr))

            return SOMEIPParameter(
                name=name,
                description=description,
                datatype=Enum(name=datatype.name(), type="enum", endianness=endian, base_type=cast(Ints, dt), entries=entries),
            )

        elif isinstance(datatype, SOMEIPBaseParameterString):
            return self.to_flync_string(datatype, name, description)

        elif isinstance(datatype, SOMEIPBaseParameterBitfield):
            return self.to_flync_bitfield(datatype, name, description)

        elif isinstance(datatype, SOMEIPBaseParameterStruct):
            return self.to_flync_struct(datatype, name, description)

        elif isinstance(datatype, SOMEIPBaseParameterUnion):
            return self.to_flync_union(datatype, name, description)

        elif isinstance(datatype, SOMEIPBaseParameterArray):
            return self.to_flync_array(datatype, name, description)

        else:
            # Fallback to UInt8 for unknown types
            print(f"WARNING: Unknown datatype '{datatype}' for parameter '{name}', using UInt8")
            return SOMEIPParameter(name=name, description=description, datatype=UInt8(type="UInt8"))  # type: ignore[call-arg,arg-type]

    def to_flync_string(self, datatype: Any, name: str, description: str = "") -> SOMEIPParameter:
        """Convert a FIBEX string to a FLYNC string type."""
        encoding = datatype.chartype() or "UTF-8"

        if encoding == "UTF-16":
            encoding = "UTF-16BE" if datatype.bigendian() else "UTF-16LE"

        if encoding not in ("UTF-8", "UTF-16BE", "UTF-16LE"):
            print(f"WARNING: Unsupported string encoding '{encoding}' for '{name}', defaulting to UTF-8")
            encoding = "UTF-8"

        encoding_lit = cast(Literal["UTF-8", "UTF-16BE", "UTF-16LE"], encoding)

        if datatype.lowerlimit() > datatype.upperlimit():
            print(f"WARNING: String {name} has lowerlimit: {datatype.lowerlimit()} > upperlimit: {datatype.upperlimit()}")
        elif datatype.upperlimit() < 0:
            print(f"WARNING: String {name} has upperlimit: {datatype.upperlimit()} and lowerlimit: {datatype.lowerlimit()}")

        if datatype.lowerlimit() == datatype.upperlimit():
            # fixed length
            tmp: FixedLengthString | DynamicLengthString = FixedLengthString(
                name=datatype.name(),
                type="fixed_length_string",
                length=datatype.upperlimit(),
                length_of_length_field=datatype.length_of_length(),
                encoding=encoding_lit,
            )  # type: ignore[call-arg]
        else:
            # variable length
            pad_to = datatype.pad_to()
            if pad_to == 0:
                pad_to = 8

            max_len = datatype.upperlimit() if datatype.upperlimit() >= 0 else None
            min_len = datatype.lowerlimit() if datatype.lowerlimit() > 0 else None
            tmp = DynamicLengthString(
                name=datatype.name(),
                type="dynamic_length_string",
                length_of_length_field=datatype.length_of_length(),
                bit_alignment=pad_to,
                encoding=encoding_lit,
                max_length=max_len,
                min_length=min_len,
            )  # type: ignore[call-arg]
        return SOMEIPParameter(name=name, description=description, datatype=tmp)

    def to_flync_bitfield(self, datatype: Any, name: str, description: str = "") -> SOMEIPParameter:
        """Convert a FIBEX bitfield to a FLYNC Bitfield."""
        from flync.model.flync_4_someip.someip_simple_datatypes import Bitfield, BitfieldEntry

        entries: list[BitfieldEntry] = []
        for item in datatype.items():
            entries.append(BitfieldEntry(name=item.name(), bitposition=item.bit_number(), description="", values=[]))

        child = datatype.child()
        if isinstance(child, SOMEIPBaseParameterBasetype):
            length = child.bitlength_encoded_type()
        else:
            # Fallback: use 8 bits
            length = 8

        return SOMEIPParameter(
            name=name,
            description=description,
            datatype=Bitfield(  # type: ignore[call-arg]
                name=child.name(),
                type="bitfield",
                length=cast(Literal[8, 16, 32, 64], length),
                fields=entries,
            ),
        )

    def to_flync_struct(self, datatype: Any, name: str, description: str = "") -> SOMEIPParameter:
        """Convert a FIBEX struct to a FLYNC Struct."""
        from flync.model.flync_4_someip.someip_complex_datatypes import Struct

        members: list[AllTypes] = []
        for m in datatype.members().values():
            child = m.child()

            # Recursively convert the child datatype, using the member's name
            child_datatype = self.to_flync_parameter(child, name_override=m.name())
            if child_datatype is None:
                print(f"WARNING: Skipping struct member '{m.name()}' (unsupported datatype)")
                continue

            # FLYNC Struct.members is a flat list of datatypes; the member name
            # is taken from member_name (if set) or the datatype's own `name` field.
            # Store the FIBEX member name in member_name so the type's own name
            # (e.g. the union type name) is preserved for display.
            flync_member_type = child_datatype.datatype.model_copy(update={"member_name": m.name()})
            members.append(flync_member_type)

        bit_alignment = datatype.pad_to()
        if bit_alignment == 0:
            bit_alignment = 8  # default
        return SOMEIPParameter(
            name=name,
            description=description,
            datatype=Struct(  # type: ignore[call-arg]
                name=datatype.name(),
                type="struct",
                members=members,
                length_of_length_field=datatype.length_of_length(),
                bit_alignment=bit_alignment,
            ),
        )

    def to_flync_union(self, datatype: Any, name: str, description: str = "") -> SOMEIPParameter:
        """Convert a FIBEX union to a FLYNC Union."""
        from flync.model.flync_4_someip.someip_complex_datatypes import Union, UnionMember

        members: list[UnionMember] = []
        for m in datatype.members().values():
            child = m.child()

            # Recursively convert the child datatype, using the member's name
            child_datatype = self.to_flync_parameter(child, name_override=m.name())
            if child_datatype is None:
                print(f"WARNING: Skipping union member '{m.name()}' (unsupported datatype)")
                continue

            members.append(
                UnionMember(type=child_datatype.datatype, index=m.index(), name=m.name(), mandatory=m.mandatory())  # type: ignore[call-arg]
            )

        bit_alignment = datatype.pad_to()
        if bit_alignment == 0:
            bit_alignment = 8  # default

        return SOMEIPParameter(
            name=name,
            description=description,
            datatype=Union(  # type: ignore[call-arg]
                name=datatype.name(),
                type="union",
                members=members,
                length_of_length_field=datatype.length_of_length(),
                length_of_type_field=datatype.length_of_type(),
                bit_alignment=bit_alignment,
            ),
        )

    def to_flync_array(self, datatype: Any, name: str, description: str = "") -> SOMEIPParameter | None:
        """Convert a FIBEX array to a FLYNC ArrayType."""
        from flync.model.flync_4_someip.someip_complex_datatypes import ArrayDimension, ArrayType

        child = datatype.child()

        # Recursively convert the child datatype
        child_datatype = self.to_flync_parameter(child)
        if child_datatype is None:
            print(f"WARNING: Array '{name}' has unsupported element type, skipping")
            return None

        # Build dimensions from the array
        dimensions: list[ArrayDimension] = []
        for dim in datatype.dims().values():
            kind = "fixed" if dim.lowerlimit() == dim.upperlimit() else "dynamic"
            # Only set bit_alignment if non-zero
            bit_alignment = dim.pad_to() if dim.pad_to() > 0 else None
            dimension = ArrayDimension(
                kind=cast(Literal["fixed", "dynamic"], kind),
                length=dim.upperlimit() if kind == "fixed" else None,
                length_of_length_field=dim.length_of_length() if kind == "dynamic" else None,
                upper_limit=dim.upperlimit(),
                lower_limit=dim.lowerlimit(),
                bit_alignment=bit_alignment,
            )
            dimensions.append(dimension)

        return SOMEIPParameter(
            name=name,
            description=description,
            datatype=ArrayType(  # type: ignore[call-arg]
                name=datatype.name(),
                type="array",
                dimensions=dimensions,
                element_type=child_datatype.datatype,
            ),
        )

    def create_someip_parameter_typedef(self, name: str, name2: str, child: SOMEIPBaseDatatype) -> SOMEIPParameterTypedef:
        ret = SOMEIPParameterTypedef(self.__globalid_typedefs, name, name2, child)
        self.__globalid_typedefs += 1
        return ret

    # -------------------------------------------------------------------------
    # CAN channel/frame/PDU/signal conversion
    # -------------------------------------------------------------------------

    _FIBEX_TO_SIGNAL_DATA_TYPE = {
        "A_UINT8": SignalDataType.UINT8,
        "A_UINT16": SignalDataType.UINT16,
        "A_UINT32": SignalDataType.UINT32,
        "A_UINT64": SignalDataType.UINT64,
        "A_INT8": SignalDataType.INT8,
        "A_INT16": SignalDataType.INT16,
        "A_INT32": SignalDataType.INT32,
        "A_INT64": SignalDataType.INT64,
        "A_FLOAT32": SignalDataType.FLOAT32,
        "A_FLOAT64": SignalDataType.FLOAT64,
        "A_BYTEFIELD": SignalDataType.BYTEARRAY,
        "A_ASCIISTRING": SignalDataType.CHAR,
    }
    _SIGNAL_DATA_TYPE_TO_FIBEX = {v: k for k, v in _FIBEX_TO_SIGNAL_DATA_TYPE.items()}

    _ALLOWED_CAN_BAUD_RATES: tuple[CANBaudRate, ...] = (
        10_000,
        20_000,
        50_000,
        100_000,
        125_000,
        250_000,
        500_000,
        1_000_000,
    )

    @classmethod
    def _basetype_to_signal_data_type(cls, basetype: str) -> SignalDataType:
        """Map a FIBEX BASE-DATA-TYPE string directly to a FLYNC SignalDataType.

        A_UINT8 → UINT8, A_UINT16 → UINT16, … The bit_length for the FLYNC
        Signal should come from the returned type's natural_bit_width().
        """

        return cls._FIBEX_TO_SIGNAL_DATA_TYPE.get(basetype, SignalDataType.BYTEARRAY)

    @classmethod
    def _nearest_can_baud_rate(cls, speed: int | None) -> CANBaudRate:
        if speed is None:
            return 500_000
        if speed in cls._ALLOWED_CAN_BAUD_RATES:
            return speed
        nearest = min(cls._ALLOWED_CAN_BAUD_RATES, key=lambda r: abs(r - speed))
        print(f"WARNING: CAN speed {speed} not in allowed FLYNC baud rates; using {nearest}")
        return nearest

    def _cluster_speed_for_channel(self, channel_name: str) -> CANBaudRate:
        cluster_id = self.__channel_to_cluster.get(channel_name)
        if cluster_id is None:
            return 500_000
        speed = self.__cluster_info.get(cluster_id, {}).get("speed")
        return self._nearest_can_baud_rate(speed)

    _FIBEX_TO_FLYNC_USAGE_MAPPING = {
        "APPLICATION": "application",
        "BAP": "bap",
        "DIAG-REQUEST": "diag_request",
        "DIAG-RESPONSE": "diag_response",
        "DIAG-STATE": "diag_state",
        "NM": "network_management",
        "OTHER": "other",
        "SERVICE": "service",
        "TPL": "tpl",
        "XCP_PRE_CONFIGURED": "xcp_pre_configured",
        "XCP_RUNTIME_CONFIGURED": "xcp_runtime_configured",
    }

    def _flync_pdu_type(self, pdu: Any) -> FLYNCUsage:
        if pdu is None:
            return "other"
        return cast(FLYNCUsage, self._FIBEX_TO_FLYNC_USAGE_MAPPING.get(pdu.pdu_type(), "other"))

    def _flync_frame_type(self, frame: Any) -> FLYNCUsage:
        if frame is None:
            return "other"
        return cast(FLYNCUsage, self._FIBEX_TO_FLYNC_USAGE_MAPPING.get(frame.frame_type(), "other"))

    def _build_flync_multiplexed_pdu(
        self, base_pdu: Any, pdu_byte_len: int, flync_sigs: dict[str, Signal]
    ) -> tuple[MultiplexedPDU, list[StandardPDU]] | None:
        """Convert a BaseMultiplexPDU into a FLYNC MultiplexedPDU.

        Each mux group and the static group reference a standalone StandardPDU, placed at the
        segment offset via PDUInstance.bit_position; signal positions are relative to that PDU.
        The segment length is given by the referenced PDU's length. FLYNC has no segment byte
        order, so it is not exported.
        """
        switch = base_pdu.switch()
        seg_positions = base_pdu.segment_positions()
        pdu_instances_map = base_pdu.pdu_instances()

        if switch is None or not seg_positions:
            print(f"WARNING: Multiplex PDU {base_pdu.name()} is missing switch or segment info. Skipping.")
            return None

        seg = seg_positions[0]
        seg_offset = int(seg.bit_position())
        seg_bit_len = int(seg.bit_length())

        # Selector signal (synthetic — not a regular FIBEX signal)
        _sel_dt = {8: SignalDataType.UINT8, 16: SignalDataType.UINT16, 32: SignalDataType.UINT32}
        sel_dt = _sel_dt.get(int(switch.bit_length()), SignalDataType.UINT8)
        try:
            selector_flync_sig = Signal(
                name=switch.name(),
                bit_length=int(switch.bit_length()),
                data_type=sel_dt,
                factor=1.0,
                offset=0.0,
            )
        except Exception as e:
            print(f"WARNING: Could not create selector signal for {base_pdu.name()}: {type(e).__name__}: {e}")
            return None

        sel_endianness = _fibex_endianness_to_flync(switch.is_high_low_byte_order())
        selector_si = SignalInstance(
            signal=selector_flync_sig,
            bit_position=int(switch.bit_position()),
            endianness=sel_endianness,
        )

        # Build one MuxGroup per switch code; signals use absolute bit positions
        mux_groups: list[MuxGroup] = []
        sub_pdus: list[StandardPDU] = []
        for switch_code in sorted(pdu_instances_map.keys()):
            sub_pdu = pdu_instances_map[switch_code]
            if sub_pdu is None:
                continue
            group_sigs: list[SignalInstance] = []
            for si in sub_pdu.signal_instances_sorted_by_bit_position():
                sig = si.signal()
                if sig is None:
                    continue
                flync_sig = flync_sigs.get(sig.id())
                if flync_sig is None:
                    continue
                # Sub-PDU signals are relative to the sub-PDU (and thus to the mux
                # segment); the PDUInstance.bit_position below places the whole
                # sub-PDU at the segment offset within the multiplexed PDU.
                group_sigs.append(
                    SignalInstance(
                        signal=flync_sig,
                        bit_position=int(si.bit_position() or 0),
                        endianness=_fibex_endianness_to_flync(si.is_high_low_byte_order()),
                    )
                )
            try:
                group_pdu = StandardPDU(
                    type="standard",
                    name=sub_pdu.name(),
                    length=max(1, seg_bit_len // 8),
                    pdu_usage=self._flync_pdu_type(sub_pdu),
                    signals=group_sigs,
                )
                sub_pdus.append(group_pdu)
                mux_groups.append(MuxGroup(selector_value=switch_code, pdu=PDUInstance(pdu_ref=group_pdu.name, bit_position=seg_offset)))
            except Exception as e:
                print(f"WARNING: Could not create MuxGroup for {base_pdu.name()} switch_code={switch_code}: {type(e).__name__}: {e}")

        if not mux_groups:
            print(f"WARNING: Multiplex PDU {base_pdu.name()} has no valid mux groups. Skipping.")
            return None

        # Build static_group PDU if a static PDU exists
        static_seg_pdu_combinations = base_pdu.static_seg_pdu_combinations()

        static_base_pdu: BasePDU | None = None
        static_segs: list[BaseMultiplexPDUSegmentPosition] | None = None
        # TODO: support more than 1 static segment PDU
        if len(static_seg_pdu_combinations) > 0 and len(static_seg_pdu_combinations[0]) >= 2:
            static_segs, static_base_pdu = static_seg_pdu_combinations[0]

        static_flync_pdu: StandardPDU | None = None
        static_seg = static_segs[0] if static_segs else None
        static_seg_offset = 0
        if static_base_pdu is not None and static_seg is not None:
            static_seg_offset = int(static_seg.bit_position())
            static_sigs: list[SignalInstance] = []
            for si in static_base_pdu.signal_instances_sorted_by_bit_position():
                sig = si.signal()
                if sig is None:
                    continue
                flync_sig = flync_sigs.get(sig.id())
                if flync_sig is None:
                    continue
                rel_bit_pos = int(si.bit_position() or 0)
                static_sigs.append(
                    SignalInstance(
                        signal=flync_sig,
                        bit_position=rel_bit_pos,
                        endianness=_fibex_endianness_to_flync(si.is_high_low_byte_order()),
                    )
                )
            try:
                static_len = max(1, int(static_seg.bit_length()) // 8)
                static_flync_pdu = StandardPDU(
                    type="standard",
                    name=static_base_pdu.name(),
                    length=static_len,
                    pdu_usage=self._flync_pdu_type(base_pdu),
                    signals=static_sigs,
                )
                sub_pdus.append(static_flync_pdu)
            except Exception as e:
                print(f"WARNING: Could not create static group PDU for {base_pdu.name()}: {type(e).__name__}: {e}")

        try:
            flync_pdu = MultiplexedPDU(
                type="multiplexed",
                name=base_pdu.name(),
                length=pdu_byte_len,
                pdu_usage=self._flync_pdu_type(base_pdu),
                selector_signal=selector_si,
                static_group=(
                    [PDUInstance(pdu_ref=static_flync_pdu.name, bit_position=static_seg_offset)] if static_flync_pdu is not None else None
                ),
                mux_groups=mux_groups,
            )
            return flync_pdu, sub_pdus
        except Exception as e:
            print(f"WARNING: Could not create FLYNC MultiplexedPDU for {base_pdu.name()}: {type(e).__name__}: {e}")
            return None

    # ------------------------------------------------------------------
    # FlexRay
    #
    # The base classes carry no FlexRay cluster, key-slot or connector data, so the
    # cluster layout is *reconstructed* from what is there: controllers, their
    # interfaces (= FIBEX channels, with physical channel A/B) and the frame
    # triggerings. See docs in FLYNC-TODOS.md for what is lost.
    # ------------------------------------------------------------------
    _FLEXRAY_REPETITIONS = (1, 2, 4, 5, 8, 10, 16, 20, 32, 40, 50, 64)

    @staticmethod
    def _flexray_phys_channel(iface: BaseInterface) -> str:
        """Physical FlexRay channel ("A"/"B") of an interface; the parser hands over the FIBEX string although it is typed as int."""
        ch = cast(Any, iface.flexray_channel())
        return str(ch).strip().upper() if ch is not None and str(ch).strip().upper() in ("A", "B") else "A"

    @staticmethod
    def _is_flexray_iface(iface: BaseInterface) -> bool:
        return iface.flexray_channel() is not None or iface.is_flexray()

    @classmethod
    def _flexray_timing_key(cls, ft: Any) -> tuple[int, int, int] | None:
        """``(slot, base_cycle, cycle_repetition)`` of a FIBEX FlexRay frame triggering, or ``None`` if FLYNC cannot express it.

        A FIBEX CYCLE-COUNTER (transmitted once in cycle ``counter``) becomes base cycle ``counter`` with the longest repetition (64).
        """
        slot, counter, base, rep = ft.scheduling()
        if base is None and rep is None and counter is not None:
            base, rep = counter, 64
        base = 0 if base is None else base
        rep = 1 if rep is None else rep
        if rep not in cls._FLEXRAY_REPETITIONS or not 0 <= base < rep:
            return None
        return int(slot), int(base), int(rep)

    def _flexray_layout(self) -> dict[str, Any]:
        """Group FlexRay FIBEX channels into clusters and collect frames and timings per cluster.

        Channels are joined into one cluster when one controller has interfaces on both
        (a FlexRay controller belongs to exactly one cluster). A channel nobody shares is a cluster of its own.
        """
        if self.__fr_layout is not None:
            return self.__fr_layout

        parent: dict[str, str] = {}

        def find(x: str) -> str:
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        phys: dict[str, str] = {}
        for _ecu_name, base_ecu in sorted(self.__base_ecus.items()):
            for ctrl in base_ecu.controllers():
                names: list[str] = []
                for iface in ctrl.interfaces():
                    if self._is_flexray_iface(iface):
                        phys.setdefault(iface.vlanname(), self._flexray_phys_channel(iface))
                        names.append(iface.vlanname())
                for other in names[1:]:
                    parent[find(other)] = find(names[0])
                for n in names:
                    find(n)

        members: dict[str, list[str]] = {}
        for ch in sorted(parent):
            members.setdefault(find(ch), []).append(ch)
        cluster_of_channel: dict[str, str] = {}
        clusters: dict[str, list[str]] = {}
        for chans in members.values():
            cname = self._safe_name("_".join(sorted(chans)))
            clusters[cname] = sorted(chans)
            for ch in chans:
                cluster_of_channel[ch] = cname

        # frames[cluster][frame_id] = {"frame": BaseFrame, "name": str, "timings": {(slot, base, rep): {"A","B"}}}
        frames: dict[str, dict[str, dict[str, Any]]] = {c: {} for c in clusters}
        for ft in self.__fr_fts.values():
            ft_ch = self.__ft_to_channel.get(ft.id())
            base_frame = ft.frame()
            if ft_ch is None or ft_ch not in cluster_of_channel or base_frame is None:
                continue
            cname = cluster_of_channel[ft_ch]
            timing_key = self._flexray_timing_key(ft)
            if timing_key is None:
                _slot, counter, base, rep = ft.scheduling()
                print(
                    f"WARNING: FlexRay frame triggering {ft.id()}: unsupported cycle repetition {rep} / base cycle {base} "
                    f"/ cycle counter {counter}; skipping"
                )
                continue
            entry = frames[cname].setdefault(base_frame.id(), {"frame": base_frame, "timings": {}})
            entry["timings"].setdefault(timing_key, set()).add(phys.get(ft_ch, "A"))
        for cname, fdict in frames.items():
            used: set[str] = set()
            for fid in sorted(fdict, key=lambda i: (fdict[i]["frame"].name(), i)):
                name = fdict[fid]["frame"].name()
                if name in used:
                    name = f"{name}_{self._safe_name(fid)}"
                    print(f"WARNING: FlexRay frame name '{fdict[fid]['frame'].name()}' is not unique in cluster {cname}; using '{name}'")
                used.add(name)
                fdict[fid]["name"] = name

        self.__fr_layout = {"phys": phys, "clusters": clusters, "cluster_of_channel": cluster_of_channel, "frames": frames}
        return self.__fr_layout

    def _build_flexray_clusters(self, flync_pdu_by_id: dict[str, StandardPDU | MultiplexedPDU]) -> list[FlexRayCluster]:
        layout = self._flexray_layout()
        ret: list[FlexRayCluster] = []
        for cname, chans in sorted(layout["clusters"].items()):
            flync_frames: list[FlexRayFrame] = []
            for fid in sorted(layout["frames"][cname], key=lambda i: layout["frames"][cname][i]["name"]):
                entry = layout["frames"][cname][fid]
                base_frame: BaseFrame = entry["frame"]
                timings: list[FlexRayFrameTiming] = []
                for (slot, base, rep), chset in sorted(entry["timings"].items()):
                    channel = FlexRayFrameChannel.AB if chset == {"A", "B"} else FlexRayFrameChannel(sorted(chset)[0])
                    try:
                        timings.append(FlexRayFrameTiming(slot_id=slot, base_cycle=base, cycle_repetition=cast(Any, rep), channel=channel))
                    except Exception as e:
                        print(f"WARNING: Could not create FlexRay timing for {base_frame.name()}: {type(e).__name__}: {e}")
                if not timings:
                    continue
                packed_pdus: list[PDUInstance] = []
                for pi in base_frame.pdu_instances().values():
                    pdu = pi.pdu()
                    flync_pdu = flync_pdu_by_id.get(pdu.id()) if pdu is not None else None
                    if flync_pdu is not None:
                        packed_pdus.append(PDUInstance(pdu_ref=flync_pdu.name, bit_position=int(pi.bit_position() or 0)))
                try:
                    frame_len = int(base_frame.byte_length())
                except (TypeError, ValueError):
                    frame_len = 8
                try:
                    flync_frames.append(
                        FlexRayFrame(
                            name=entry["name"],
                            length=frame_len,
                            timings=timings,
                            packed_pdus=packed_pdus,
                            frame_usage=self._flync_frame_type(base_frame),
                        )
                    )
                except Exception as e:
                    print(f"WARNING: Could not create FLYNC FlexRayFrame for {base_frame.name()}: {type(e).__name__}: {e}")

            # The base classes carry NO cluster parameters, so these are placeholders derived from the frames.
            max_slot = max((t.slot_id for f in flync_frames for t in f.timings), default=2)
            max_len = max((f.length for f in flync_frames), default=0)
            static_payload = min(254, max_len + (max_len % 2))
            phys_of = {layout["phys"][c]: c for c in chans}
            try:
                cluster = FlexRayCluster(
                    name=cname,
                    description=json.dumps({"fibex_channels": phys_of, "cluster_parameters": "placeholder (not in FIBEX model)"}),
                    timing=FlexRayClusterTiming(),  # FLYNC defaults: 5 ms cycle, 1 us macrotick
                    static_slot_count=max(2, min(max_slot, 1023)),
                    static_payload_length=static_payload,
                    channels=[FlexRayChannelName(c) for c in sorted(phys_of)],
                    frames=flync_frames,
                )
            except Exception as e:
                print(f"WARNING: Could not create FLYNC FlexRayCluster {cname}: {type(e).__name__}: {e}")
                continue
            self.__fr_built_placements[cname] = {
                (f.name, t.slot_id, t.base_cycle, t.cycle_repetition): t.channel for f in flync_frames for t in f.timings
            }
            ret.append(cluster)
        return ret

    def _create_flync_channels(self) -> FLYNCChannelConfig | None:
        if not self.__can_frames and not self.__socket_pdu_insts:
            return None

        # Map ft.id() → channel_name (already built in create_interface overrides)
        # Set of frame IDs that have at least one CAN FT (used by the Ethernet
        # container fallback below to skip frames already emitted as CAN frames).
        frame_ids_with_can_ft = {ft.frame().id() for ft in self.__can_fts.values() if ft.frame() is not None}
        frame_ids_with_can_ft |= {ft.frame().id() for ft in self.__fr_fts.values() if ft.frame() is not None}  # FlexRay frames, too

        # Map frame_id → publisher ECU name (first ECU with an output FT for this frame)
        frame_to_publisher: dict[str, str] = {}
        for ecu_name, fts in self.__ecu_frame_fts.items():
            for ft in fts["out"]:
                if ft.is_can() and ft.frame() is not None:
                    frame_to_publisher.setdefault(ft.frame().id(), ecu_name)

        # Build FLYNC Signal objects (keyed by signal ID).
        # The FLYNC type is derived directly from the FIBEX BASE-DATA-TYPE.
        # Use the coded bit length from the original FIBEX signal (bit_length()),
        # falling back to the natural width of the data type if unset or invalid.
        flync_sigs: dict[str, Signal] = {}
        for sig_id, base_sig in self.__can_signals.items():
            dt = self._basetype_to_signal_data_type(base_sig.basetype())
            # Preserve the exact bit length from FIBEX; default to natural width
            bit_len = base_sig.bit_length()
            if bit_len is None or bit_len <= 0:
                bit_len = dt.natural_bit_width() or 8
            value_encoding = None
            try:
                single_entries: dict[int, str] = {}
                range_entries: list[tuple[int, int, str]] = []
                for text, start, end in base_sig.compu_consts() or []:
                    name = text or ""
                    try:
                        if start is None or end is None:
                            raise ValueError("missing limit")
                        lo, hi = int(start), int(end)
                    except ValueError:
                        print(f"WARNING: Signal {base_sig.name()} has invalid range: {start=} {end=}")
                        continue
                    if lo == hi:
                        if lo in single_entries:
                            print(
                                f"WARNING: Overwriting value encoding for value {lo}: "
                                f"{single_entries[lo]} -> {name}. "
                                f"Signal: {base_sig.name()}!"
                            )
                        single_entries[lo] = name
                    else:
                        range_entries.append((lo, hi, name))

                if range_entries:
                    entries: list[TextEntry] = []
                    for lo, hi, name in range_entries:
                        te = TextEntry(from_value=lo, to_value=hi, label=name)
                        entries.append(te)
                    for lo, name in single_entries.items():
                        te = TextEntry(from_value=lo, to_value=lo, label=name)
                        entries.append(te)
                    if entries:
                        value_encoding = TextTable(type="text_table", entries=entries)
                elif single_entries:
                    entries_tt: list[TextEntry] = []
                    for v, label in single_entries.items():
                        entries_tt.append(TextEntry(from_value=v, to_value=v, label=label))
                    if entries_tt:
                        value_encoding = TextTable(type="text_table", entries=entries_tt)

                flync_sigs[sig_id] = Signal(
                    name=base_sig.name(),
                    bit_length=bit_len,
                    data_type=dt,
                    factor=float(base_sig.scaler() or 1.0),
                    offset=float(base_sig.offset() or 0.0),
                    value_encoding=value_encoding,
                )
            except Exception as e:
                print(f"WARNING: Could not create FLYNC Signal for {base_sig.name()}: {type(e).__name__}: {e}")
                print(f"   {base_sig.basetype()=}")
                print(f"   Signal(name={base_sig.name()},")
                print(f"          bit_length={bit_len},")
                print(f"          data_type={dt},")
                print(f"          factor={float(base_sig.scaler() or 1.0)},")
                print(f"          offset={float(base_sig.offset() or 0.0)},")
                print(f"          value_encoding={value_encoding})")

        # Build FLYNC PDU objects (StandardPDU for regular PDUs, MultiplexedPDU for mux PDUs).
        # Sub-PDUs of a mux PDU are embedded inside the MultiplexedPDU's mux_groups and must
        # NOT be written as standalone files to avoid FLYNC UniqueName registry conflicts.
        flync_pdus: list[StandardPDU | MultiplexedPDU] = []
        flync_pdu_by_id: dict[str, StandardPDU | MultiplexedPDU] = {}
        for pdu_id, base_pdu in self.__can_pdus.items():
            if pdu_id in self.__mux_sub_pdu_ids:
                continue
            pdu_byte_len = base_pdu.byte_length()
            try:
                pdu_byte_len = int(pdu_byte_len)
            except (TypeError, ValueError):
                pdu_byte_len = 1
            flync_pdu: StandardPDU | MultiplexedPDU | None = None
            if base_pdu.is_multiplex_pdu():
                result = self._build_flync_multiplexed_pdu(base_pdu, pdu_byte_len, flync_sigs)
                if result is not None:
                    flync_pdu, sub_pdus = result
                    # Register mux sub-PDUs as standalone named PDUs so the FLYNC
                    # PDUInstance references (mux_groups pdu / static_group) resolve.
                    flync_pdus.extend(sub_pdus)
                else:
                    flync_pdu = None
            else:
                sig_insts: list[SignalInstance] = []
                for si in cast(BasePDU, base_pdu).signal_instances_sorted_by_bit_position():
                    sig = si.signal()
                    if sig is None:
                        continue
                    flync_sig = flync_sigs.get(sig.id())
                    if flync_sig is None:
                        continue
                    bit_pos = si.bit_position()
                    if bit_pos is None:
                        bit_pos = 0
                    sig_insts.append(
                        SignalInstance(
                            signal=flync_sig,
                            bit_position=int(bit_pos),
                            endianness=_fibex_endianness_to_flync(si.is_high_low_byte_order()),
                        )
                    )
                try:
                    flync_pdu = StandardPDU(
                        type="standard",
                        name=base_pdu.name(),
                        length=pdu_byte_len,
                        pdu_usage=self._flync_pdu_type(base_pdu),
                        signals=sig_insts,
                    )
                except Exception as e:
                    print(f"WARNING: Could not create FLYNC PDU for {base_pdu.name()}: {type(e).__name__}: {e}")
                    continue

            if flync_pdu is not None:
                flync_pdus.append(flync_pdu)
                flync_pdu_by_id[pdu_id] = flync_pdu

        # Build FLYNC CANFrame objects grouped by channel.
        # We emit one FLYNC frame per FIBEX frame-triggering. FLYNC frames no
        # longer require globally unique names (Frame is no longer a UniqueName)
        # and CANFrameRef references frames by (bus, CAN ID), so we keep the
        # original FIBEX frame name to preserve a clean round-trip.
        flync_frames_by_channel: dict[str, list[CANFrame | CANFDFrame | J1939Frame]] = {}
        for ft in self.__can_fts.values():
            base_frame = ft.frame()
            if base_frame is None:
                continue
            channel_name = self.__ft_to_channel.get(ft.id())
            if channel_name is None:
                continue
            packed_pdus: list[PDUInstance] = []
            for pi in base_frame.pdu_instances().values():
                pdu = pi.pdu()
                if pdu is None:
                    continue
                flync_pdu = flync_pdu_by_id.get(pdu.id())
                if flync_pdu is None:
                    continue
                bit_pos = pi.bit_position()
                if bit_pos is None:
                    bit_pos = 0
                packed_pdus.append(PDUInstance(pdu_ref=flync_pdu.name, bit_position=int(bit_pos)))
            frame_byte_len = base_frame.byte_length()
            try:
                frame_byte_len = int(frame_byte_len)
            except (TypeError, ValueError):
                frame_byte_len = 8
            try:
                name_id = base_frame.name()
                flync_frame: CANFrame | CANFDFrame
                if ft.is_can_fd():
                    # What about the bit_rate_switch?
                    flync_frame = CANFDFrame(
                        type="can_fd",
                        name=name_id,
                        can_id=ft.can_id(),
                        id_format="extended_29bit" if ft.is_extended_id() else "standard_11bit",
                        length=frame_byte_len,
                        packed_pdus=packed_pdus,
                        frame_usage=self._flync_frame_type(base_frame),
                    )
                    flync_frames_by_channel.setdefault(channel_name, []).append(flync_frame)
                else:
                    flync_frame = CANFrame(
                        type="can",
                        name=name_id,
                        can_id=ft.can_id(),
                        id_format="extended_29bit" if ft.is_extended_id() else "standard_11bit",
                        length=frame_byte_len,
                        packed_pdus=packed_pdus,
                        frame_usage=self._flync_frame_type(base_frame),
                    )
                    flync_frames_by_channel.setdefault(channel_name, []).append(flync_frame)
            except Exception as e:
                print(f"WARNING: Could not create FLYNC CANFrame for {base_frame.name()}: {type(e).__name__}: {e}")

        # Build FLYNC ContainerPDU objects for Ethernet frames (no CAN frame triggering).
        flync_eth_containers: list[ContainerPDU] = []
        for frame_id, base_frame in self.__can_frames.items():
            if frame_id in frame_ids_with_can_ft:
                continue  # already handled as a CAN frame
            contained_pdus: list[ContainedPDURef] = []
            for idx, pi in enumerate(base_frame.pdu_instances().values()):
                pdu = pi.pdu()
                if pdu is None:
                    continue
                flync_pdu = flync_pdu_by_id.get(pdu.id())
                if flync_pdu is None:
                    continue
                contained_pdus.append(ContainedPDURef(header_id=idx + 1, pdu_ref=flync_pdu.name, offset=pi.bit_position()))
            frame_byte_len = base_frame.byte_length()
            try:
                frame_byte_len = int(frame_byte_len)
            except (TypeError, ValueError):
                frame_byte_len = 8
            # ContainerPDU requires length >= len(contained_pdus) * header_overhead (8 bytes at 32+32 bits)
            min_length = len(contained_pdus) * 8
            try:
                # TODO: get header_id if it makes sense!
                header_id = 0
                flync_eth_containers.append(
                    ContainerPDU(
                        name=base_frame.name(),
                        pdu_id=header_id,
                        length=max(frame_byte_len, min_length),
                        header=ContainerPDUHeader(id_length_bits=32, length_field_bits=32),
                        contained_pdus=contained_pdus,
                    )
                )
            except Exception as e:
                print(f"WARNING: Could not create FLYNC ContainerPDU for {base_frame.name()}: {type(e).__name__}: {e}")

        # Build FLYNC ContainerPDU "carrier" entries for PDUs attached directly to
        # sockets (PDUs in/out).  Each carrier is keyed by (PDU name, network
        # header ID) so a PDU that appears on different sockets with different
        # header IDs keeps each context's own header ID.  The original PDU name is
        # stored in the carrier's description so the round-trip parser can restore
        # the correct name, while pdu_id carries the header ID.
        socket_carrier_names: set[str] = set()
        for eth_inst in self.__socket_pdu_insts:
            pdu = eth_inst.pdu()
            inst_header_id = eth_inst.header_id()
            if pdu is None or inst_header_id is None:
                continue
            name = pdu.name()
            carrier_name = self._socket_carrier_name(name, inst_header_id)
            if carrier_name in socket_carrier_names:
                continue
            socket_carrier_names.add(carrier_name)
            pdu_len = pdu.byte_length()
            try:
                pdu_len = int(pdu_len)
            except (TypeError, ValueError):
                pdu_len = 1
            try:
                flync_eth_containers.append(
                    ContainerPDU(
                        name=carrier_name,
                        pdu_id=inst_header_id,
                        length=max(pdu_len, 8),
                        header=ContainerPDUHeader(id_length_bits=32, length_field_bits=32),
                        pdu_usage=self._flync_pdu_type(pdu),
                        description=json.dumps({"pdu": name}),
                        contained_pdus=[],
                    )
                )
            except Exception as e:
                print(f"WARNING: Could not create FLYNC PDU carrier for socket PDU {name}: {type(e).__name__}: {e}")

        flync_flexray_clusters = self._build_flexray_clusters(flync_pdu_by_id)

        if not flync_frames_by_channel and not flync_eth_containers and not flync_flexray_clusters:
            return None

        # Build one CANBus per channel
        can_buses: list[CANBus] = []
        for channel_name, frames in sorted(flync_frames_by_channel.items()):
            baud_rate = self._cluster_speed_for_channel(channel_name)
            fd_enabled = False
            fd_speed: int = 2_000_000
            for f in frames:
                if f.type == "can_fd":
                    fd_enabled = True
                    fd_speed = 2_000_000
            try:
                if fd_enabled:
                    can_buses.append(CANBus(name=channel_name, baud_rate=baud_rate, frames=frames, fd_enabled=fd_enabled, fd_baud_rate=fd_speed))
                else:
                    can_buses.append(CANBus(name=channel_name, baud_rate=baud_rate, frames=frames))
            except Exception as e:
                print(f"WARNING: Could not create FLYNC CANBus for {channel_name}: {type(e).__name__}: {e}")

        return FLYNCChannelConfig(
            pdus=flync_pdus,
            can_buses=can_buses if can_buses else None,
            flexray_clusters=flync_flexray_clusters if flync_flexray_clusters else None,
            ethernet_pdu_containers=flync_eth_containers if flync_eth_containers else None,
        )

    def create_someip_service(
        self,
        name: str,
        serviceid: int,
        majorver: int,
        minorver: int,
        methods: dict[int, SOMEIPBaseServiceMethod],
        events: dict[int, SOMEIPBaseServiceEvent],
        fields: dict[int, SOMEIPBaseServiceField],
        eventgroups: dict[int, SOMEIPBaseServiceEventgroup],
    ) -> SOMEIPBaseService:
        ret = SOMEIPBaseService(name, serviceid, majorver, minorver, methods, events, fields, eventgroups)
        self._create_flync_service_interface(name, serviceid, majorver, minorver, methods, events, fields, eventgroups)
        return ret

    def _create_flync_service_interface(
        self,
        name: str,
        serviceid: int,
        majorver: int,
        minorver: int,
        methods: dict[int, SOMEIPBaseServiceMethod],
        events: dict[int, SOMEIPBaseServiceEvent],
        fields: dict[int, SOMEIPBaseServiceField],
        eventgroups: dict[int, SOMEIPBaseServiceEventgroup],
    ) -> None:

        # Methods
        flync_methods: list[SOMEIPRequestResponseMethod | SOMEIPFireAndForgetMethod] = list()
        for m in methods.values():
            call_type = m.calltype()
            # Map calltype to FLYNC type
            if call_type == "REQUEST_RESPONSE":
                method_type = "request_response"
            elif call_type == "FIRE_AND_FORGET":
                method_type = "fire_and_forget"
            else:
                method_type = "request_response"  # default

            # Convert in/out params to FLYNC parameters
            input_params: list[SOMEIPParameter] = []
            for p in m.inparams():
                result = self.to_flync_parameter(p)
                if result is not None:
                    input_params.append(result)
                else:
                    print(f"WARNING: Skipping unsupported input parameter in method '{m.name()}'")

            output_params: list[SOMEIPParameter] = []
            for p in m.outparams():
                result = self.to_flync_parameter(p)
                if result is not None:
                    output_params.append(result)
                else:
                    print(f"WARNING: Skipping unsupported output parameter in method '{m.name()}'")

            # Create FLYNC method
            if method_type == "request_response":
                flync_methods.append(
                    SOMEIPRequestResponseMethod(
                        name=m.name(),
                        id=m.methodid(),
                        reliable=m.reliable(),
                        input_parameters=input_params,
                        output_parameters=output_params,
                    )
                )
            else:
                flync_methods.append(
                    SOMEIPFireAndForgetMethod(
                        name=m.name(),
                        id=m.methodid(),
                        reliable=m.reliable(),
                        input_parameters=input_params,
                    )
                )
            # print(f"INFO: Created FLYNC method '{m.name()}' (id: 0x{m.methodid():04x}, type: {method_type})")

        # Events
        flync_events: dict[int, SOMEIPEvent] = dict()
        for e in events.values():
            params: list[SOMEIPParameter] = list()
            for p in e.params():
                result = self.to_flync_parameter(p)
                if result is not None:
                    params.append(result)
                else:
                    print(f"WARNING: Skipping unsupported parameter in event '{e.name()}'")

            flync_events[e.methodid()] = SOMEIPEvent(
                name=e.name(),
                id=e.methodid(),
                reliable=e.reliable(),
                parameters=params,
            )

        # Fields
        flync_fields: dict[int | None, SOMEIPField] = dict()  # keyed by f.id() (unique per field)
        flync_fields_by_notifier: dict[int, SOMEIPField] = dict()  # keyed by notifier_id (for eventgroup lookup)
        for f in fields.values():
            notifier_id = f.notifierid()
            getter_id = None
            setter_id = None
            getter = f.getter()
            setter = f.setter()
            notifier = f.notifier()

            if getter is not None:
                getter_id = getter.methodid()
            if setter is not None:
                setter_id = setter.methodid()

            # Determine reliability based on field type
            reliable = False
            getter_reliable = getter.reliable() if getter else None
            setter_reliable = setter.reliable() if setter else None
            notifier_reliable = notifier.reliable() if notifier else None

            # Check if all reliable values are the same (ignore absent accessors)
            reliable_values = {v for v in (getter_reliable, setter_reliable, notifier_reliable) if v is not None}
            if len(reliable_values) > 1:
                print(
                    f"WARNING: Field '{f.name()}' has mismatched reliability values: getter={getter_reliable}, setter={setter_reliable}, "
                    f"notifier={notifier_reliable}"
                )

            if getter is not None and getter.reliable():
                reliable = getter.reliable()
            elif setter is not None and setter.reliable():
                reliable = setter.reliable()
            elif notifier is not None and notifier.reliable():
                reliable = notifier.reliable()

            params = list()
            for p in f.params() or []:
                result = self.to_flync_parameter(p)
                if result is not None:
                    params.append(result)
                else:
                    print(f"WARNING: Skipping unsupported parameter in field '{f.name()}'")

            # Create FLYNC field; use f.id() as the unique key so that fields
            # without a notifier (notifier_id=None) don't overwrite each other.
            field_key = f.id()
            flync_field = SOMEIPField(
                name=f.name(),
                getter_id=getter_id,
                setter_id=setter_id,
                notifier_id=notifier_id,
                reliable=reliable,
                parameters=params,
            )
            flync_fields[field_key] = flync_field
            if notifier_id is not None:
                flync_fields_by_notifier[notifier_id] = flync_field

        # Eventgroups
        flync_eventgroups: list[SOMEIPEventgroup] = list()
        missing_events = 0
        missing_fields = 0
        for eg in eventgroups.values():
            eg_events: list[SOMEIPEvent | SOMEIPField] = list()
            eg_fields: list[SOMEIPEvent | SOMEIPField] = list()
            for eid in eg.eventids():
                if eid in flync_events:
                    eg_events.append(flync_events[eid])
                else:
                    missing_events += 1
                    print(f"WARNING: Service 0x{serviceid:04x} Evengroup 0x{eg.id():04x} references unknown Event ID: 0x{eid:04x}")
            for fid in eg.fieldids():
                # Fields are referenced by their notifier ID
                if fid in flync_fields_by_notifier:
                    # Add field to eventgroup
                    eg_fields.append(flync_fields_by_notifier[fid])
                else:
                    missing_fields += 1
                    print(f"WARNING: Service 0x{serviceid:04x} Evengroup 0x{eg.id():04x} references unknown Field Notifier ID: 0x{fid:04x}")

            flync_eventgroups.append(
                SOMEIPEventgroup(
                    name=eg.name(),
                    id=eg.id(),
                    # multicast_treshold
                    events=list(eg_events + eg_fields),
                )
            )

        if missing_events or missing_fields:
            print(
                f"WARNING: Service 0x{serviceid:04x}: {missing_events} dangling event refs, "
                f"{missing_fields} dangling field refs across {len(flync_eventgroups)} eventgroup(s)"
            )

        tmp = SOMEIPServiceInterface(
            name=name,
            id=serviceid,
            major_version=majorver,
            minor_version=minorver,
            fields=list(flync_fields.values()),
            events=list(flync_events.values()),
            eventgroups=flync_eventgroups,
            methods=flync_methods,
            meta=self.someip_metadata(),
        )

        self.__flync_someip_services.append(tmp)

    @staticmethod
    def embedded_metadata(target_system: str) -> EmbeddedMetadata:
        return EmbeddedMetadata(
            type="embedded",
            author="FIBEXConverter",
            compatible_flync_version=BaseVersion(version_schema="semver", version=FLYNC_VERSION),
            target_system=target_system,
        )

    @staticmethod
    def ecu_metadata() -> ECUMetadata:
        return ECUMetadata(
            type="ecu",
            author="FIBEXConverter",
            compatible_flync_version=BaseVersion(version_schema="semver", version=FLYNC_VERSION),
        )

    @staticmethod
    def someip_metadata() -> SOMEIPServiceMetadata:
        return SOMEIPServiceMetadata(
            type="someip_service",
            author="FIBEXConverter",
            compatible_flync_version=BaseVersion(version_schema="semver", version=FLYNC_VERSION),
        )

    @staticmethod
    def system_metadata() -> SystemMetadata:
        return SystemMetadata(
            type="system",
            author="FIBEXConverter",
            compatible_flync_version=BaseVersion(version_schema="semver", version=FLYNC_VERSION),
            release=BaseVersion(version_schema="semver", version=FLYNC_VERSION),
        )

    def ecus(self) -> list[ECU]:
        return self.__flync_ecus

    def someipsd_config(self) -> SDConfig:
        return SDConfig(ip_address=self.__flync_someipsd_addr, port=self.__flync_someipsd_port, sd_timings=self.__flync_someipsd_timings)

    def someip_config(self) -> SOMEIPConfig:
        return SOMEIPConfig(sd_config=self.someipsd_config(), services=self.__flync_someip_services, someip_timings=self.__flync_someip_timings)

    def _can_transceiver(self, bus_name: str) -> CANTransceiver | CANFDTransceiver:
        """CAN (FD) transceiver fast enough for the bus; FD if the bus carries CAN FD frames."""
        speed = int(self._cluster_speed_for_channel(bus_name))
        if bus_name in self.__fd_buses:
            fd_rate = next((r for r in (2_000_000, 4_000_000, 5_000_000, 8_000_000) if r >= speed), 8_000_000)
            return CANFDTransceiver(max_baud_rate=cast(Any, fd_rate))
        return CANTransceiver(max_baud_rate=cast(Any, 500_000 if speed <= 500_000 else 1_000_000))

    def topology(self) -> FLYNCTopology:
        st = SystemTopology(connections=cast(list[EthernetPointToPointConnection | EthernetMultidropConnection], self.__flync_connections))
        can_topology = None
        if self.__flync_can_bus_ports:
            can_topology = CANTopology(
                connections=[
                    CANBusConnection(id=bus, nodes=[CANBusNode(ecu_port=p) for p in sorted(ports)])
                    for bus, ports in sorted(self.__flync_can_bus_ports.items())
                ]
            )
        flexray_topology = None
        fr_connections = [
            FlexRayClusterConnection(id=cluster, nodes=[FlexRayClusterNode(ecu_port=p) for p in sorted(ports)])
            for cluster, ports in sorted(self.__flync_fr_cluster_ports.items())
            if cluster in self.__fr_built_placements
        ]
        if fr_connections:
            flexray_topology = FlexRayTopology(connections=fr_connections)
        return FLYNCTopology(ethernet_topology=st, can_topology=can_topology, flexray_topology=flexray_topology)

    def create_flync_model(self) -> None:
        self._create_flync_ecus_impl()
        channel_config = self._create_flync_channels()
        # general should be optional but FLYNCWorkspace does not respect that
        general_config = FLYNCCommunicationConfig(
            someip_config=self.someip_config(),
            tcp_profiles=[self.__flync_tcp_profile],
            channels=channel_config,
        )
        self.__flync_model = FLYNCModel(ecus=self.ecus(), communication=general_config, topology=self.topology(), metadata=self.system_metadata())

    def save_flync_model(self, target_dir: str) -> None:
        workspace_config = WorkspaceConfiguration(exclude_unset=False)
        self.__flync_workspace = FLYNCWorkspace("FLYNC_WORKSPACE", workspace_path=target_dir, configuration=workspace_config)
        assert self.__flync_model is not None
        self.__flync_workspace.load_model(flync_model=self.__flync_model, file_path=target_dir)
        _use_eventgroup_name_references(target_dir)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Converting configuration to FLYNC model.")
    parser.add_argument("type", choices=parser_formats, help="format")
    parser.add_argument(
        "filename",
        help="filename or directory",
        type=lambda x: is_file_or_dir_valid(parser, x),
    )
    parser.add_argument(
        "--ecu-name-mapping",
        type=lambda x: is_file_valid(parser, x),
        default=None,
        help="Key/Value CSV file",
    )
    parser.add_argument("--generate-switch-port-names", action="store_true")
    parser.add_argument("--generate-vlan-names", action="store_true")
    parser.add_argument(
        "--mcast-list",
        type=lambda x: is_file_valid(parser, x),
        default=None,
        help="Semicolon Separated List of Static Multicast Entries",
    )
    parser.add_argument(
        "--multicast-names",
        type=lambda x: is_file_valid(parser, x),
        default=None,
        help="Address/Name CSV file",
    )
    parser.add_argument(
        "--plugin",
        help="filename of parser plugin",
        type=lambda x: is_file_valid(parser, x),
        default=None,
    )

    args = parser.parse_args()
    return args


def main() -> None:
    global g_gen_portid

    print("Converting configuration to FLYNC Model (experimental!)")
    args = parse_arguments()

    g_gen_portid = args.generate_switch_port_names

    ecu_name_mapping = {}
    if args.ecu_name_mapping is not None:
        with open(args.ecu_name_mapping, "r") as f:
            ecu_name_mapping = read_csv_to_dict(f)

    conf_factory = SimpleConfigurationFactory()
    output_dir = parse_input_files(
        args.filename,
        args.type,
        conf_factory,
        plugin_file=args.plugin,
        ecu_name_replacement=ecu_name_mapping,
    )

    print("Generating output directories:")
    assert output_dir is not None
    target_dir = os.path.join(output_dir, "flync")
    if not os.path.exists(target_dir):
        os.makedirs(target_dir)
        time.sleep(0.5)

    print("Creating FLYNC model:")
    conf_factory.create_flync_model()

    print("Saving FLYNC model:")
    conf_factory.save_flync_model(os.path.abspath(target_dir))

    print("Done.")


# only call main, if we are started directly
if __name__ == "__main__":
    main()

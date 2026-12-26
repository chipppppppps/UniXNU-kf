/* fuxi 2026-11-26: from ljhhkx529/QcomBaseband baseband/coachz_bb_pdp.cpp (282adce). */
// SPDX-License-Identifier: BSD-2-Clause
// Included by coachz_baseband.cpp. XNU's raw-IP KPI joins the existing IPA MAPv4 backend.
// CommCenter owns WDS and address configuration; this layer never dials or invents addresses.
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/kpi_mbuf.h>
#include <net/if.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
#include <net/kpi_protocol.h>
extern "C" {
#include <net/bpf.h>
}
#include <netinet/in.h>
extern "C" {
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/udp.h>
#include <netinet/udp_var.h>
extern struct ipstat ipstat;
extern struct udpstat udpstat;
}

extern "C" int coachz_modem_data_send(uint32_t, const uint8_t *, uint32_t);
extern "C" void coachz_modem_data_receiver(void (*)(uint32_t, const uint8_t *, uint32_t, uint32_t));

namespace {
struct bb_pdp_if {
  ifnet_t ifp;
  mbuf_t head, tail;
  uint32_t queued, families, blocked;
  uint64_t tx, rx, dropped, busy, requested;
};
static uint32_t bb_pdp_mtu_cap(void);
static bb_pdp_if bb_pdp_ifaces[CBP_INTERFACES];
static IOLock *bb_pdp_lock;
static uint32_t bb_pdp_initialized;

static errno_t bb_pdp_demux(ifnet_t, mbuf_t m, char *, protocol_family_t *family)
{
  uint8_t first;
  if (mbuf_copydata(m, 0, 1, &first)) return ENOENT;
  *family = first >> 4 == 4 ? PF_INET : first >> 4 == 6 ? PF_INET6 : 0;
  return *family ? 0 : EPROTONOSUPPORT;
}
static errno_t bb_pdp_add_proto(ifnet_t, protocol_family_t f, const ifnet_demux_desc *, uint32_t)
{ return f == PF_INET || f == PF_INET6 ? 0 : EPROTONOSUPPORT; }
static errno_t bb_pdp_del_proto(ifnet_t ifp, protocol_family_t family)
{
  printf("COACHZ pdp: unplumb unit %u family %u\n", ifnet_unit(ifp), family);
  return 0;
}
static errno_t bb_pdp_input(ifnet_t ifp, protocol_family_t f, mbuf_t m, char *)
{
  if (proto_input(f, m)) { mbuf_freem(m); ifnet_stat_increment_in(ifp, 0, 0, 1); }
  return 0;
}
static errno_t bb_pdp_pre_output(ifnet_t, protocol_family_t, mbuf_t *, const sockaddr *, void *, char *, char *)
{ return 0; }  // raw IP: no link header, software checksums, no advertised offloads
// in_domifattach/proto_plumb is used again after CommCenter tears an IP service down.
// Match XNU's utun_attach_proto contract, including EEXIST for an attached protocol.
static errno_t bb_pdp_plumb(ifnet_t ifp, protocol_family_t family)
{
  ifnet_attach_proto_param proto = {};
  proto.input = bb_pdp_input; proto.pre_output = bb_pdp_pre_output;
  const errno_t error = ifnet_attach_protocol(ifp, family, &proto);
  printf("COACHZ pdp: plumb unit %u family %u result %d\n", ifnet_unit(ifp), family, error);
  return error;
}
static errno_t bb_pdp_ioctl(ifnet_t ifp, unsigned long cmd, void *data)
{
  switch (cmd) {
    case SIOCGIFDEVMTU: {  // breezeczz/unixnu-xigua 424863b: the flowswitch asks for the device MTU range
      auto *ifr = static_cast<ifreq *>(data);
      ifr->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
      ifr->ifr_devmtu.ifdm_min = bb_pdp_mtu_cap() < 1280u ? bb_pdp_mtu_cap() : 1280;
      ifr->ifr_devmtu.ifdm_max = bb_pdp_mtu_cap();
      return 0;
    }
    case SIOCSIFMTU: {
      const int mtu = static_cast<ifreq *>(data)->ifr_mtu;
      if (mtu < 1280 || mtu > 1492) return EINVAL;
      return ifnet_set_mtu(ifp, static_cast<uint32_t>(mtu) < bb_pdp_mtu_cap() ? static_cast<uint32_t>(mtu) : bb_pdp_mtu_cap());
    }
    case SIOCSIFFLAGS: case SIOCSIFADDR: case SIOCSIFDSTADDR: return 0;
    default:
      printf("COACHZ pdp: ioctl 0x%lx unit %u unsupported\n", cmd, ifnet_unit(ifp));
      return EOPNOTSUPP;
  }
}
static errno_t bb_pdp_output(ifnet_t ifp, mbuf_t m)
{
  auto *p = static_cast<bb_pdp_if *>(ifnet_softc(ifp));
  __atomic_fetch_add(&p->requested, 1u, __ATOMIC_RELAXED);
  const size_t len = mbuf_pkthdr_len(m);
  uint8_t first = 0;
  if (!len || len > ifnet_mtu(ifp) || mbuf_copydata(m, 0, 1, &first)) { mbuf_freem(m); return EMSGSIZE; }
  const uint32_t bit = cbp_family_bit(first >> 4);
  IOLockLock(bb_pdp_lock);
  if (!bit || !(p->families & bit) || p->blocked || p->queued == 64u) {
    p->dropped++; IOLockUnlock(bb_pdp_lock); mbuf_freem(m); return ENETDOWN;
  }
  mbuf_setnextpkt(m, nullptr);
  if (p->tail) mbuf_setnextpkt(p->tail, m); else p->head = m;
  p->tail = m; p->queued++;
  IOLockUnlock(bb_pdp_lock);
  return 0;
}
// The non-legacy (start) model, which lets Skywalk attach a flowswitch to pdp_ip (xigua 424863b): the stack
// queues on the ifnet and calls start, which moves the packets into the same queue the legacy output used.
static void bb_pdp_start(ifnet_t ifp)
{
  mbuf_t m = nullptr;
  while (!ifnet_dequeue(ifp, &m) && m) { (void)bb_pdp_output(ifp, m); m = nullptr; }
}
// Claude 12-13: cc5 had 366 IPA RX frames handed here but pdp rx 0 and drop 0; count every early return.
static uint32_t bb_rx_calls, bb_rx_badmux, bb_rx_lastmux, bb_rx_notup, bb_rx_alloc, bb_rx_inerr, bb_rx_lasterr, bb_rx_logged;
// 12-13 Claude: uplink size buckets (<128, <512, <1024, >=1024) and every packet of 512 bytes or more, up to 48 of them, so the
// seconds before a modem fatal show whether large packets (real TCP traffic since 68f0adf) come first.
static uint32_t bb_tx_bucket[4], bb_tx_big_logged;
// 12-13 Claude: bb2 sent three 1420-byte TCP packets and the modem died within a second; every earlier crash also came
// as real traffic started. pmtu=N (576..1492) caps the cellular interface MTU so TCP stays below N, to test whether
// large uplink packets trigger it. Default 1492, unchanged.
static uint32_t bb_pdp_mtu_cap(void)
{
  static uint32_t cap;
  if (!cap) { uint32_t v = 0; cap = (PE_parse_boot_argn("pmtu", &v, sizeof v) && v >= 576u && v <= 1492u) ? v : 1492u;
             if (cap != 1492u) printf("COACHZ pdp: mtu capped at %u (pmtu)\n", cap); }
  return cap;
}
static void bb_pdp_receive(uint32_t mux, const uint8_t *ip, uint32_t n, uint32_t version)
{
  bb_rx_calls++; bb_rx_lastmux = mux;
  if (bb_rx_logged < 6u && ip && n >= 20u) {
    bb_rx_logged++;
    printf("COACHZ pdp rx: mux %u len %u v%u hdr %02x %02x %02x %02x proto %u src %u.%u.%u.%u dst %u.%u.%u.%u\n", mux, n, version,
      ip[0], ip[1], ip[2], ip[3], ip[9], ip[12], ip[13], ip[14], ip[15], ip[16], ip[17], ip[18], ip[19]);
  }
  // Claude 12-13: all1 showed every downlink QMAP frame with mux 0 (503 of 503, valid IPv4) while the uplink uses mux 1.
  // The modem does not tag the downlink here, so mux 0 goes to the first unit that has this IP family active.
  if (mux == 0u && bb_pdp_lock) {
    IOLockLock(bb_pdp_lock);
    for (uint32_t i = 0; i < CBP_INTERFACES; i++)
      if (bb_pdp_ifaces[i].ifp && (bb_pdp_ifaces[i].families & cbp_family_bit(version)) && !bb_pdp_ifaces[i].blocked) { mux = i + 1u; break; }
    IOLockUnlock(bb_pdp_lock);
  }
  if (!bb_pdp_lock || !cbp_mux_ok(mux) || !n || (version != 4 && version != 6)) { bb_rx_badmux++; return; }
  auto *p = &bb_pdp_ifaces[mux - 1u];
  IOLockLock(bb_pdp_lock);
  const bool usable = p->ifp && (p->families & cbp_family_bit(version)) && !p->blocked;
  if (!usable) p->dropped++;
  IOLockUnlock(bb_pdp_lock);
  if (!usable || !(ifnet_flags(p->ifp) & IFF_UP)) { bb_rx_notup++; return; }
  mbuf_t m = nullptr;
  if (mbuf_allocpacket(MBUF_DONTWAIT, n, nullptr, &m) || !m) { bb_rx_alloc++; return; }
  if (mbuf_copyback(m, 0, n, ip, MBUF_DONTWAIT)) { bb_rx_alloc++; mbuf_freem(m); return; }
  mbuf_pkthdr_setrcvif(m, p->ifp);
  mbuf_pkthdr_setheader(m, mbuf_data(m));  // xigua: the flowswitch reads the header pointer
  bpf_tap_in(p->ifp, DLT_RAW, m, nullptr, 0);
  ifnet_stat_increment_param inc = {};
  inc.packets_in = 1; inc.bytes_in = n;
  const errno_t error = ifnet_input(p->ifp, m, &inc);
  if (error) { bb_rx_inerr++; bb_rx_lasterr = (uint32_t)error; mbuf_freem(m); }
  else p->rx++;
}
static void bb_pdp_init()
{
  if (bb_pdp_initialized) return;
  bb_pdp_lock = IOLockAlloc();
  if (!bb_pdp_lock) return;
  const errno_t ipv4 = proto_register_plumber(PF_INET, IFNET_FAMILY_CELLULAR, bb_pdp_plumb, nullptr);
  const errno_t ipv6 = proto_register_plumber(PF_INET6, IFNET_FAMILY_CELLULAR, bb_pdp_plumb, nullptr);
  printf("COACHZ pdp: protocol plumbers IPv4 %d IPv6 %d\n", ipv4, ipv6);
  for (uint32_t i = 0; i < CBP_INTERFACES; i++) {
    auto *p = &bb_pdp_ifaces[i];
    char uniqueid[16];
    snprintf(uniqueid, sizeof uniqueid, "pdp_ip%u", i);
    ifnet_init_eparams init = {};
    init.ver = IFNET_INIT_CURRENT_VERSION; init.len = sizeof init;
    init.uniqueid = uniqueid; init.uniqueid_len = static_cast<uint32_t>(strlen(uniqueid));
    init.flags = 0;
    init.sndq_maxlen = 128;
    init.name = "pdp_ip"; init.unit = i;
    init.family = IFNET_FAMILY_CELLULAR; init.type = IFT_CELLULAR; init.softc = p;
    init.start = bb_pdp_start; init.demux = bb_pdp_demux;
    init.add_proto = bb_pdp_add_proto; init.del_proto = bb_pdp_del_proto; init.ioctl = bb_pdp_ioctl;
    errno_t error = ifnet_allocate_extended(&init, &p->ifp);
    if (!error) {
      ifnet_set_hdrlen(p->ifp, 0); ifnet_set_addrlen(p->ifp, 0);
      ifnet_set_mtu(p->ifp, bb_pdp_mtu_cap());  // IPA MTU minus MAPv4 headers, as rmnet_vnd_headroom
      ifnet_set_flags(p->ifp, IFF_POINTOPOINT | IFF_MULTICAST, 0xffff);
      ifnet_set_eflags(p->ifp, IFEF_NOAUTOIPV6LL, IFEF_NOAUTOIPV6LL);
      error = ifnet_attach(p->ifp, nullptr);
      if (error) { ifnet_release(p->ifp); p->ifp = nullptr; }
    }
    if (!error) {
      error = bb_pdp_plumb(p->ifp, PF_INET);
      if (!error || error == EEXIST) error = bb_pdp_plumb(p->ifp, PF_INET6);
      if (!error || error == EEXIST) error = bpf_attach(p->ifp, DLT_RAW, 0, nullptr, nullptr);
    }
    printf("COACHZ pdp: pdp_ip%u mux %u registered result %d (initially down)\n", i, i + 1u, error);
  }
  coachz_modem_data_receiver(bb_pdp_receive);
  bb_pdp_initialized = 1;
}
// Wi-Fi thread only; never hold bb_lock while calling the network stack or ringing GSI.
static void bb_pdp_poll()
{
  if (!bb_pdp_initialized) return;
  uint32_t active[CBP_INTERFACES];
  IOLockLock(bb_lock);
  for (uint32_t i = 0; i < CBQ_MAX_CLIENTS; i++) {
    if (!bb_qmux.client[i].used || bb_qmux.client[i].service != CBD_SVC_WDS ||
        bb_pdp_owners[i] != (1u + bb_qmux.client[i].cid + (uint32_t(bb_qmux.client[i].channel) << 8)))
      bzero(&bb_pdp_clients[i], sizeof bb_pdp_clients[i]);
  }
  const bool dap_ok = bb_data.ul_dap == bb_data.dl_dap &&
    (bb_data.ul_dap == CBD_DAP_QMAP || bb_data.ul_dap == CBD_DAP_QMAPV4 || bb_data.ul_dap == CBD_DAP_QMAPV5);
  const bool ready = bb_data.step == CBD_DONE && !bb_data.dpm_error && !bb_data.wda_error &&
    bb_data.llp == CBD_LLP_RAW_IP && dap_ok;
  for (uint32_t i = 0; i < CBP_INTERFACES; i++) active[i] = ready ? cbp_active_families(bb_pdp_clients, CBQ_MAX_CLIENTS, i + 1u) : 0;
  IOLockUnlock(bb_lock);
  for (uint32_t i = 0; i < CBP_INTERFACES; i++) {
    auto *p = &bb_pdp_ifaces[i];
    if (!p->ifp) continue;
    IOLockLock(bb_pdp_lock);
    const bool changed = p->families != active[i];
    p->families = active[i];
    IOLockUnlock(bb_pdp_lock);
    if (changed) {
      ifnet_set_flags(p->ifp, active[i] ? IFF_RUNNING : 0, IFF_RUNNING);
      printf("COACHZ pdp: pdp_ip%u active families %u\n", i, active[i]);
    }
    for (unsigned batch = 0; batch < 16; batch++) {
      IOLockLock(bb_pdp_lock);
      mbuf_t m = p->head;
      if (m) { p->head = mbuf_nextpkt(m); if (!p->head) p->tail = nullptr; p->queued--; mbuf_setnextpkt(m, nullptr); }
      const bool usable = p->families && !p->blocked;
      IOLockUnlock(bb_pdp_lock);
      if (!m) break;
      uint8_t ip[1492];
      const uint32_t n = static_cast<uint32_t>(mbuf_pkthdr_len(m));
      int error = ENETDOWN;
      if (usable && (ifnet_flags(p->ifp) & IFF_UP) && !mbuf_copydata(m, 0, n, ip) &&
          (active[i] & cbp_family_bit(ip[0] >> 4))) error = coachz_modem_data_send(i + 1u, ip, n);
      if (error == EBUSY) {
        IOLockLock(bb_pdp_lock);
        if (p->queued >= 64u) { p->dropped++; IOLockUnlock(bb_pdp_lock); mbuf_freem(m); break; }
        mbuf_setnextpkt(m, p->head); p->head = m; if (!p->tail) p->tail = m; p->queued++; p->busy++;
        IOLockUnlock(bb_pdp_lock);
        break;
      }
      if (!error) {
        bb_tx_bucket[n < 128u ? 0 : n < 512u ? 1 : n < 1024u ? 2 : 3]++;
        if (n >= 512u && bb_tx_big_logged < 48u) {
          bb_tx_big_logged++;
          const uint32_t v = ip[0] >> 4, proto = v == 4 ? ip[9] : ip[6];
          const uint32_t ihl = v == 4 ? (ip[0] & 0xfu) * 4u : 40u;
          const uint32_t dport = (n >= ihl + 4u) ? ((uint32_t)ip[ihl + 2u] << 8 | ip[ihl + 3u]) : 0u;
          printf("COACHZ pdp tx big: #%u unit %u len %u v%u proto %u dport %u at %llu ms\n", bb_tx_big_logged, i, n, v, proto, dport,
                 (unsigned long long)(mach_absolute_time() / 24000ull));
        }
        bpf_tap_out(p->ifp, DLT_RAW, m, nullptr, 0); p->tx++; ifnet_stat_increment_out(p->ifp, 1, n, 0);
      }
      else { p->dropped++; ifnet_stat_increment_out(p->ifp, 0, 0, 1); }
      mbuf_freem(m);
    }
  }
}
static IOReturn bb_pdp_block(uint32_t unit, uint32_t blocked)
{
  if (unit >= CBP_INTERFACES || !bb_pdp_lock) return kIOReturnBadArgument;
  IOLockLock(bb_pdp_lock); bb_pdp_ifaces[unit].blocked = !!blocked; IOLockUnlock(bb_pdp_lock);
  return kIOReturnSuccess;
}
static void bb_pdp_report(unsigned second)
{
  if (!bb_pdp_lock) return;
  IOLockLock(bb_pdp_lock);
  for (uint32_t i = 0; i < CBP_INTERFACES; i++) {
    const auto &p = bb_pdp_ifaces[i];
    printf("COACHZ pdp: %u s unit %u families %u blocked %u queued %u tx %llu rx %llu drop %llu busy %llu\n",
      second, i, p.families, p.blocked, p.queued, p.tx, p.rx, p.dropped, p.busy);
    if (i == 0) printf("COACHZ pdp txsize: %u s <128 %u <512 %u <1024 %u >=1024 %u\n", second,
      bb_tx_bucket[0], bb_tx_bucket[1], bb_tx_bucket[2], bb_tx_bucket[3]);
    if (i == 0) printf("COACHZ pdp rxpath: %u s calls %u badmux %u lastmux %u notup %u alloc %u inerr %u lasterr %u\n",
      second, bb_rx_calls, bb_rx_badmux, bb_rx_lastmux, bb_rx_notup, bb_rx_alloc, bb_rx_inerr, bb_rx_lasterr);
    if (p.ifp && (p.requested || p.rx)) printf("COACHZ pdp stack: %u s unit %u requested %llu flags 0x%x mtu %u\n",
      second, i, p.requested, ifnet_flags(p.ifp), ifnet_mtu(p.ifp));
  }
  IOLockUnlock(bb_pdp_lock);
  printf("COACHZ pdp IP: %u s in %u delivered %u checksum %u short %u badlen %u noroute %u UDP in %u out %u checksum %u noport %u full %u\n",
    second, ipstat.ips_total, ipstat.ips_delivered, ipstat.ips_badsum, ipstat.ips_tooshort, ipstat.ips_badlen, ipstat.ips_noroute,
    udpstat.udps_ipackets, udpstat.udps_opackets, udpstat.udps_badsum, udpstat.udps_noport, udpstat.udps_fullsock);
}
}

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Minimal SM8550 (IPA v5.5) cellular data plane draft for fuxi.
 * Gated behind boot-arg "fuxi-ipa-data=1"; default off so control plane / SMS is untouched.
 *
 * Every physical base, register offset, bitfield, and descriptor layout is verified against
 * mainline torvalds/linux/master:
 *   - arch/arm64/boot/dts/qcom/sm8550.dtsi:3078-3080 (ipa-reg 0x03F40000, gsi 0x03E04000)
 *   - drivers/net/ipa/data/ipa_data-v5.5.c:110-158  (AP_MODEM_TX ch 11 ep 2, AP_MODEM_RX ch 1 ep 23)
 *   - drivers/net/ipa/reg/gsi_reg-v5.0.c:19-156     (GSI_EE_AP = 0 channel/event/doorbell/cmd regs)
 *   - drivers/net/ipa/reg/ipa_reg-v5.5.c:315-452    (ENDP_INIT_* stride 0x80)
 *   - drivers/net/ipa/gsi_reg.h:188-209             (GSI_CH_* / GSI_EVT_* opcodes)
 *   - drivers/net/ipa/gsi_trans.c:68-86             (struct gsi_tre, GSI_RE_XFER = 0x2)
 *   - drivers/net/ipa/gsi.c:103-111                 (struct gsi_event)
 */
#ifndef FUXI_IPA_DATA_H
#define FUXI_IPA_DATA_H

#include <stdint.h>
#include <string.h>

extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);
extern void *IOMallocContiguous(vm_size_t size, vm_size_t alignment, uint64_t *physicalAddress);
extern int PE_parse_boot_argn(const char *, void *, int);

/* SM8550 IPA v5.5 AP endpoints (Xiaomi SM8550 kalama_ipa_utils.c:5196,5308 & ipa_data-v5.5.c) */
#define FUXI_IPA_V55_TX_CH      11u  /* IPA_CLIENT_APPS_WAN_PROD channel_id */
#define FUXI_IPA_V55_TX_EP      2u   /* IPA_CLIENT_APPS_WAN_PROD endpoint_id */
#define FUXI_IPA_V55_RX_CH      1u   /* IPA_CLIENT_APPS_WAN_CONS channel_id */
/* 12-13 (Claude): the registers were programmed on ep 24 while INIT_MODEM_DRIVER told the modem ep 23. Mainline
   ipa_data-v5.5.c says 23 (ch 1); Qualcomm's ipa_utils.c IPA_5_5 says WAN_CONS = 24 (ch 1), 23 = COAL_CONS. Both
   places now take the one value, default 24; fuxi-ipa-rxep=23 selects mainline's. */
static inline uint32_t fuxi_ipa_rx_ep(void)
{
    static uint32_t ep;
    if (!ep) {
        uint32_t v = 24u;
        PE_parse_boot_argn("fuxi-ipa-rxep", &v, sizeof v);
        ep = (v == 23u) ? 23u : 24u;
        printf("FUXI_MODEM: ipa-data modem rx ep %u (registers and INIT_MODEM_DRIVER)\n", ep);
    }
    return ep;
}
#define FUXI_IPA_V55_RX_EP      (fuxi_ipa_rx_ep())
#define CI_V55_EP_AP_MODEM_RX   (fuxi_ipa_rx_ep())
#define FUXI_IPA_V55_CMD_CH     12u  /* IPA_ENDPOINT_AP_COMMAND_TX channel_id */
#define FUXI_IPA_V55_CMD_EP     14u  /* IPA_ENDPOINT_AP_COMMAND_TX endpoint_id */
#define FUXI_IPA_V55_LAN_RX_EP  16u  /* IPA_ENDPOINT_AP_LAN_RX endpoint_id (DMA/default route dest) */
#define FUXI_IPA_V55_TX_EV      0u   /* AP event ring 0 for TX */
#define FUXI_IPA_V55_RX_EV      1u   /* AP event ring 1 for RX */
#define FUXI_IPA_V55_CMD_EV     2u   /* AP event ring 2 for COMMAND_TX */

/* GSI v5.0 AP EE (GSI_EE_AP = 0) register offsets from 0x03E04000 (gsi_reg-v5.0.c) */
#define FUXI_GSI_CH_CNTXT_0(c)    (0x14000u + 0x80u * (c)) /* gsi_reg-v5.0.c:29 */
#define FUXI_GSI_CH_CNTXT_1(c)    (0x14004u + 0x80u * (c)) /* gsi_reg-v5.0.c:37 */
#define FUXI_GSI_CH_CNTXT_2(c)    (0x14008u + 0x80u * (c)) /* gsi_reg-v5.0.c:39 */
#define FUXI_GSI_CH_CNTXT_3(c)    (0x1400cu + 0x80u * (c)) /* gsi_reg-v5.0.c:41 */
#define FUXI_GSI_CH_QOS(c)        (0x14048u + 0x80u * (c)) /* gsi_reg-v5.0.c:56 */
#define FUXI_GSI_EV_CNTXT_0(e)    (0x1c000u + 0x80u * (e)) /* gsi_reg-v5.0.c:80 */
#define FUXI_GSI_EV_CNTXT_1(e)    (0x1c004u + 0x80u * (e)) /* gsi_reg-v5.0.c:87 */
#define FUXI_GSI_EV_CNTXT_2(e)    (0x1c008u + 0x80u * (e)) /* gsi_reg-v5.0.c:90 */
#define FUXI_GSI_EV_CNTXT_3(e)    (0x1c00cu + 0x80u * (e)) /* gsi_reg-v5.0.c:93 */
#define FUXI_GSI_EV_CNTXT_4(e)    (0x1c010u + 0x80u * (e)) /* gsi_reg-v5.0.c:96 */
#define FUXI_GSI_EV_CNTXT_8(e)    (0x1c020u + 0x80u * (e)) /* gsi_reg-v5.0.c:105 */
#define FUXI_GSI_EV_CNTXT_9(e)    (0x1c024u + 0x80u * (e)) /* gsi_reg-v5.0.c:108 */
#define FUXI_GSI_CH_DOORBELL_0(c) (0x24000u + 0x08u * (c)) /* gsi_reg-v5.0.c:129 */
#define FUXI_GSI_EV_DOORBELL_0(e) (0x24800u + 0x08u * (e)) /* gsi_reg-v5.0.c:132 */
#define FUXI_GSI_STATUS_V50        0x25000u                /* gsi_reg-v5.0.c:139 */
#define FUXI_GSI_CH_CMD            0x25008u                /* gsi_reg-v5.0.c:147 */
#define FUXI_GSI_EV_CH_CMD         0x25010u                /* gsi_reg-v5.0.c:155 */
#define FUXI_GSI_HW_PARAM_2        0x25040u                /* gsi_reg-v5.0.c:180 */
#define FUXI_GSI_HW_PARAM_4        0x25050u                /* gsi_reg-v5.0.c:188 */
#define FUXI_GSI_CNTXT_INTSET      0x25220u                /* gsi_reg-v5.0.c:235 */
#define FUXI_GSI_ERROR_LOG         0x25240u                /* gsi_reg-v5.0.c:248 */
#define FUXI_GSI_ERROR_LOG_CLR     0x25244u                /* gsi_reg-v5.0.c:250 */

/* IPA v5.5 global & endpoint register offsets from 0x03F40000 (ipa_reg-v5.5.c) */
#define FUXI_IPA_REG_ROUTE              0x0054u /* ROUTE_DEF_PIPE[7:0], ROUTE_FRAG_DEF_PIPE[15:8] */
#define FUXI_IPA_REG_SHARED_MEM_SIZE    0x005cu /* MEM_SIZE[15:0], MEM_BADDR[31:16] (8-byte units) */
#define FUXI_IPA_REG_CACHE_FLUSH        0x0404u /* FILT_ROUT_CACHE_FLUSH: ROUTER=BIT(0), FILTER=BIT(4) */
#define FUXI_IPA_ENDP_CFG(ep)           (0x1008u + 0x80u * (ep))
#define FUXI_IPA_ENDP_NAT(ep)           (0x100cu + 0x80u * (ep))
#define FUXI_IPA_ENDP_HDR(ep)           (0x1010u + 0x80u * (ep))
#define FUXI_IPA_ENDP_HDR_EXT(ep)       (0x1014u + 0x80u * (ep))
#define FUXI_IPA_ENDP_HDR_MMASK(ep)     (0x1018u + 0x80u * (ep))
#define FUXI_IPA_ENDP_MODE(ep)          (0x1020u + 0x80u * (ep))
#define FUXI_IPA_ENDP_AGGR(ep)          (0x1024u + 0x80u * (ep))
#define FUXI_IPA_ENDP_HOLB_EN(ep)       (0x102cu + 0x80u * (ep)) /* ipa_reg-v5.5.c ENDP_INIT_HOL_BLOCK_EN */
#define FUXI_IPA_ENDP_HOLB_TIMER(ep)    (0x1030u + 0x80u * (ep)) /* ENDP_INIT_HOL_BLOCK_TIMER: TIMER_LIMIT[4:0], GRAN_SEL[9:8] */
#define FUXI_IPA_ENDP_DEAGGR(ep)        (0x1034u + 0x80u * (ep))
#define FUXI_IPA_ENDP_RSRC_GRP(ep)      (0x1038u + 0x80u * (ep))
#define FUXI_IPA_ENDP_SEQ(ep)           (0x103cu + 0x80u * (ep))
#define FUXI_IPA_ENDP_STATUS(ep)        (0x1040u + 0x80u * (ep))
#define FUXI_IPA_ENDP_FILTER_CACHE(ep)  (0x105cu + 0x80u * (ep))
#define FUXI_IPA_ENDP_ROUTER_CACHE(id)  (0x1060u + 0x80u * (id))

/* IPA immediate command opcodes (ipa_cmd.h) */
#define FUXI_IPA_CMD_V4_FILTER_INIT     0x03u
#define FUXI_IPA_CMD_V6_FILTER_INIT     0x04u
#define FUXI_IPA_CMD_V4_ROUTING_INIT    0x07u
#define FUXI_IPA_CMD_V6_ROUTING_INIT    0x08u
#define FUXI_IPA_CMD_HDR_INIT_LOCAL     0x09u
#define FUXI_IPA_CMD_REGISTER_WRITE     0x0cu
#define FUXI_IPA_CMD_DMA_SHARED_MEM     0x13u

/* Ring sizing: power of 2, 16-byte TRE/event elements (gsi_trans.c:74, gsi.c:103) */
#define FUXI_IPA_RING_COUNT 16u  /* data2: 64 (260 KiB) could not be allocated */
#define FUXI_IPA_BUF_BYTES  2048u

struct fuxi_gsi_tre {
    uint64_t addr;
    uint16_t len_opcode;
    uint16_t reserved;
    uint32_t flags; /* bit 9: IEOT, bits 23:16: GSI_RE_XFER (0x2) */
};

struct fuxi_gsi_event {
    uint64_t xfer_ptr;
    uint16_t len;
    uint8_t  reserved1;
    uint8_t  code;
    uint16_t reserved2;
    uint8_t  type;
    uint8_t  chid;
};

struct fuxi_ipa_data_state {
    vm_offset_t ipa_reg;
    vm_offset_t gsi_reg;
    uint8_t *dma_virt;
    uint64_t dma_phys;
    struct fuxi_gsi_tre   *tx_tre, *rx_tre, *cmd_tre;
    struct fuxi_gsi_event *tx_ev,  *rx_ev,  *cmd_ev;
    uint64_t tx_tre_pa, rx_tre_pa, tx_ev_pa, rx_ev_pa;
    uint64_t cmd_tre_pa, cmd_ev_pa, cmd_pl_pa, table_pa, zero_pa;
    uint8_t *cmd_pl, *table_va, *zero_va;
    uint8_t *tx_bufs, *rx_bufs;
    uint64_t tx_bufs_pa, rx_bufs_pa;
    uint32_t tx_prod, tx_ev_cons, tx_inflight;
    uint32_t rx_prod, rx_ev_cons;
    uint32_t cmd_prod, cmd_ev_cons;
    uint64_t tx_ok, rx_ok, rx_frames, tx_err;
    uint64_t rx_bad_ev;   /* 12-14: RX events that name no TRE of ours (not recycled) */
    uint8_t  ready, tried, allocated;
};

static struct fuxi_ipa_data_state fuxi_ipa_dp;
extern void *fuxi_ipa_dma_alloc(size_t bytes, uint64_t *phys);

static inline uint32_t fuxi_dp_rd(vm_offset_t b, uint32_t o) { return *(volatile uint32_t *)(b + o); }
static inline void fuxi_dp_wr(vm_offset_t b, uint32_t o, uint32_t v) { *(volatile uint32_t *)(b + o) = v; }
static inline void fuxi_dp_dcache_clean(const void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p & ~63ull, e = ((uintptr_t)p + n + 63ull) & ~63ull;
    for (; a < e; a += 64u) __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

static int fuxi_ipa_data_wanted(void)
{
    static int wanted = -1;
    if (wanted < 0) {
        unsigned v = 0, modemMode = 0;
        PE_parse_boot_argn("fuxi-modem", &modemMode, sizeof modemMode);
        wanted = PE_parse_boot_argn("fuxi-ipa-data", &v, sizeof v) ? (int)v : (modemMode >= 15);
    }
    return wanted;
}

static int fuxi_gsi_wait_state(vm_offset_t gsi, uint32_t reg_off, uint32_t want_state)
{
    for (unsigned i = 0; i < 20000u; ++i) {
        const uint32_t st = (fuxi_dp_rd(gsi, reg_off) >> 20) & 0xfu;
        if (st == want_state) return 0;
        for (volatile unsigned d = 0; d < 200u; ++d) {}
    }
    return -1;
}

/* Mainline gsi_irq_setup() (gsi.c:1968-1998): select IRQ mode (not MSI) and mask/clear all AP EE IRQs */
static void fuxi_gsi_irq_setup(vm_offset_t gsi)
{
    fuxi_dp_wr(gsi, FUXI_GSI_CNTXT_INTSET, 1u);
    fuxi_dp_wr(gsi, 0x25088u, 0u); /* CNTXT_TYPE_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x25094u, 0u); /* CNTXT_SRC_CH_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x250a0u, 0u); /* CNTXT_SRC_EV_CH_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x250acu, 0u); /* CNTXT_SRC_IEOB_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x25204u, 0u); /* CNTXT_GLOB_IRQ_EN */
    fuxi_dp_wr(gsi, 0x25210u, 0u); /* CNTXT_GSI_IRQ_EN */
    fuxi_dp_wr(gsi, 0x0c01cu, 0u); /* INTER_EE_SRC_CH_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x0c028u, 0u); /* INTER_EE_SRC_EV_CH_IRQ_MSK */
    fuxi_dp_wr(gsi, 0x25098u, ~0u); /* CNTXT_SRC_CH_IRQ_CLR */
    fuxi_dp_wr(gsi, 0x250a4u, ~0u); /* CNTXT_SRC_EV_CH_IRQ_CLR */
    fuxi_dp_wr(gsi, 0x250b0u, ~0u); /* CNTXT_SRC_IEOB_IRQ_CLR */
    fuxi_dp_wr(gsi, 0x25208u, ~0u); /* CNTXT_GLOB_IRQ_CLR */
    fuxi_dp_wr(gsi, 0x25214u, ~0u); /* CNTXT_GSI_IRQ_CLR */
    fuxi_dp_wr(gsi, FUXI_GSI_ERROR_LOG_CLR, ~0u);
    __asm__ volatile("dsb sy" ::: "memory");
}

static void fuxi_gsi_dump_hw(vm_offset_t gsi, const char *tag)
{
    const uint32_t p2 = fuxi_dp_rd(gsi, FUXI_GSI_HW_PARAM_2);
    const uint32_t p4 = fuxi_dp_rd(gsi, FUXI_GSI_HW_PARAM_4);
    const uint32_t err = fuxi_dp_rd(gsi, FUXI_GSI_ERROR_LOG);
    uint32_t nch = p2 & 0xffu;
    uint32_t nev = p4 & 0xffu;
    if (nch > 31u) nch = 31u;
    if (nev > 16u) nev = 16u;
    printf("FUXI_MODEM: ipa-data gsi[%s] HW_PARAM_2=%#x(nch=%u) HW_PARAM_4=%#x(nev=%u) ERR=%#x\n",
           tag, p2, nch, p4, nev, err);
    for (uint32_t c = 0; c < nch; ++c) {
        const uint32_t v = fuxi_dp_rd(gsi, FUXI_GSI_CH_CNTXT_0(c));
        if (v) printf("FUXI_MODEM: ipa-data gsi[%s] ch%u CNTXT_0=%#x(st=%u ee=%u id=%u dir=%u proto=%u)\n",
                      tag, c, v, (v >> 20) & 0xfu, (v >> 8) & 0xfu, (v >> 12) & 0xffu, (v >> 7) & 1u, v & 0x7fu);
    }
    for (uint32_t e = 0; e < nev; ++e) {
        const uint32_t v = fuxi_dp_rd(gsi, FUXI_GSI_EV_CNTXT_0(e));
        if (v) printf("FUXI_MODEM: ipa-data gsi[%s] ev%u CNTXT_0=%#x(st=%u ee=%u id=%u)\n",
                      tag, e, v, (v >> 20) & 0xfu, (v >> 16) & 0xfu, (v >> 8) & 0xffu);
    }
}

static int fuxi_gsi_setup_pair(vm_offset_t gsi, uint32_t ch, uint32_t ev, int toward_ipa, uint32_t tlv_count,
                               uint64_t tre_pa, uint64_t ev_pa)
{
    const uint32_t ring_bytes = FUXI_IPA_RING_COUNT * 16u;
    /* 1. Allocate event ring (GSI_EVT_ALLOCATE = 0, gsi_reg.h:206) */
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CH_CMD, (ev & 0xffu) | (0u << 24));
    __asm__ volatile("dsb sy" ::: "memory");
    if (fuxi_gsi_wait_state(gsi, FUXI_GSI_EV_CNTXT_0(ev), 1u)) return -1;
    /* EV_CHTYPE=GPI(2), EV_INTYPE=IRQ(1<<7), EV_ELEMENT_SIZE=16(16<<24) (gsi_reg-v5.0.c:70-77) */
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_0(ev), 2u | (1u << 7) | (16u << 24)); /* GSI_CHANNEL_TYPE_GPI = 2 (gsi_reg.h) */
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_1(ev), ring_bytes & 0xffffffu);
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_2(ev), (uint32_t)ev_pa);
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_3(ev), (uint32_t)(ev_pa >> 32));
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_4(ev), 0u);
    /* EV_MODT = GSI_EVT_RING_INT_MODT (32), EV_MODC = 1, and CNTXT_9..13 zero, as gsi_evt_ring_program */
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_8(ev), 32u | (1u << 16));
    fuxi_dp_wr(gsi, FUXI_GSI_EV_CNTXT_9(ev), 0u);
    for (uint32_t w = 0x28u; w <= 0x34u; w += 4u) fuxi_dp_wr(gsi, 0x1c000u + 0x80u * ev + w, 0u); /* EV_CH_E_CNTXT_10..13 */
    __asm__ volatile("dsb sy" ::: "memory");
    /* Arm event ring doorbell to last slot */
    const uint64_t ev_db = ev_pa + (uint64_t)(FUXI_IPA_RING_COUNT - 1u) * 16u;
    fuxi_dp_wr(gsi, FUXI_GSI_EV_DOORBELL_0(ev), (uint32_t)ev_db);

    /* 2. Allocate channel (GSI_CH_ALLOCATE = 0, gsi_reg.h:190) */
    const uint32_t before = fuxi_dp_rd(gsi, FUXI_GSI_CH_CNTXT_0(ch));
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CMD, (ch & 0xffu) | (0u << 24));
    __asm__ volatile("dsb sy" ::: "memory");
    if (fuxi_gsi_wait_state(gsi, FUXI_GSI_CH_CNTXT_0(ch), 1u)) {
        /* data3: ch 1 never reached ALLOCATED. Say what the channel held before and after, and the GSI error log
           (gsi_reg-v5.0.c ERROR_LOG), so the next run shows whether the modem or a bad command is in the way. */
        printf("FUXI_MODEM: ipa-data ch%u allocate: CNTXT_0 %#x -> %#x, ERROR_LOG %#x\n", ch, before,
               fuxi_dp_rd(gsi, FUXI_GSI_CH_CNTXT_0(ch)), fuxi_dp_rd(gsi, 0x25240u));
        return -2;
    }
    /* CHTYPE_PROTOCOL=GPI(2), CHTYPE_DIR=(toward_ipa?1:0)<<7, ELEMENT_SIZE=16<<24 (gsi_reg-v5.0.c:19-26) */
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CNTXT_0(ch), 2u | ((toward_ipa ? 1u : 0u) << 7) | (16u << 24)); /* GPI = 2 */
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CNTXT_1(ch), (ring_bytes & 0xffffffu) | ((ev & 0xffu) << 24));
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CNTXT_2(ch), (uint32_t)tre_pa);
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CNTXT_3(ch), (uint32_t)(tre_pa >> 32));
    /* gsi_channel_program for v5.5: WRR_WEIGHT 0, PREFETCH_MODE = ESCAPE_BUF_ONLY (1, bits 13:10), DB_IN_BYTES (bit 24) */
    fuxi_dp_wr(gsi, FUXI_GSI_CH_QOS(ch), (1u << 10) | (1u << 24));
    /* GPI scratch (struct gsi_channel_scratch_gpi): clamp max_outstanding_tre <= (RING_COUNT - 1) * 16
       so it never exceeds ring_bytes (256 B when RING_COUNT=16); SCRATCH_3 preserves bits 15:0. */
    const uint32_t max_tre = (tlv_count < FUXI_IPA_RING_COUNT - 1u) ? tlv_count : (FUXI_IPA_RING_COUNT - 1u);
    fuxi_dp_wr(gsi, 0x1404cu + 0x80u * ch, 0u);
    fuxi_dp_wr(gsi, 0x14050u + 0x80u * ch, 0u);
    fuxi_dp_wr(gsi, 0x14054u + 0x80u * ch, (max_tre * 16u) << 16);
    fuxi_dp_wr(gsi, 0x14058u + 0x80u * ch, (32u << 16) | (fuxi_dp_rd(gsi, 0x14058u + 0x80u * ch) & 0xffffu));
    __asm__ volatile("dsb sy" ::: "memory");

    return 0;
}

/* data4: START is its own step, as mainline: gsi_channel_start runs from ipa_modem_start after the modem's
   DRIVER_INIT_COMPLETE (0x35), not at setup. GSI_CH_START = 1 (gsi_reg.h:191) -> CHSTATE_STARTED = 2. */
static int fuxi_gsi_start(vm_offset_t gsi, uint32_t ch)
{
    fuxi_dp_wr(gsi, FUXI_GSI_CH_CMD, (ch & 0xffu) | (1u << 24));
    __asm__ volatile("dsb sy" ::: "memory");
    if (fuxi_gsi_wait_state(gsi, FUXI_GSI_CH_CNTXT_0(ch), 2u)) return -3;
    return 0;
}

/* Submit `count` immediate commands (1..15) on AP_COMMAND_TX (ch 12) and wait on ev 2. */
struct fuxi_ipa_immd_cmd {
    uint16_t opcode;
    uint8_t  len;
    uint8_t  payload[24];
};

static int fuxi_ipa_cmd_run(const struct fuxi_ipa_immd_cmd *cmds, unsigned count)
{
    if (!count || count >= FUXI_IPA_RING_COUNT) return -1;
    const vm_offset_t gsi = fuxi_ipa_dp.gsi_reg;
    const uint32_t first = fuxi_ipa_dp.cmd_prod;
    for (unsigned i = 0; i < count; ++i) {
        const uint32_t idx = (first + i) & (FUXI_IPA_RING_COUNT - 1u);
        uint8_t *pl = fuxi_ipa_dp.cmd_pl + (size_t)idx * 32u;
        memset(pl, 0, 32u);
        memcpy(pl, cmds[i].payload, cmds[i].len);
        fuxi_dp_dcache_clean(pl, 32u);

        fuxi_ipa_dp.cmd_tre[idx].addr = fuxi_ipa_dp.cmd_pl_pa + (uint64_t)idx * 32u;
        fuxi_ipa_dp.cmd_tre[idx].len_opcode = cmds[i].opcode;
        fuxi_ipa_dp.cmd_tre[idx].reserved = 0;
        /* GSI_RE_IMMD_CMD = 3 (bits 23:16); last TRE has IEOT(1<<9)|BEI(1<<10), others CHAIN(1<<0) */
        const int last = (i + 1u == count);
        fuxi_ipa_dp.cmd_tre[idx].flags = (3u << 16) | (last ? ((1u << 9) | (1u << 10)) : 1u);
        fuxi_dp_dcache_clean(&fuxi_ipa_dp.cmd_tre[idx], sizeof(struct fuxi_gsi_tre));
    }
    fuxi_ipa_dp.cmd_prod = (first + count) & (FUXI_IPA_RING_COUNT - 1u);
    const uint64_t db = fuxi_ipa_dp.cmd_tre_pa + (uint64_t)fuxi_ipa_dp.cmd_prod * 16u;
    fuxi_dp_wr(gsi, FUXI_GSI_CH_DOORBELL_0(FUXI_IPA_V55_CMD_CH), (uint32_t)db);
    __asm__ volatile("dsb sy" ::: "memory");

    const uint32_t want_tre = (first + count - 1u) & (FUXI_IPA_RING_COUNT - 1u);
    const uint32_t ev_base = (uint32_t)fuxi_ipa_dp.cmd_ev_pa;
    const uint32_t tre_base = (uint32_t)fuxi_ipa_dp.cmd_tre_pa;
    for (unsigned tries = 0; tries < 40000u; ++tries) {
        const uint32_t hw = fuxi_dp_rd(gsi, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_CMD_EV));
        const uint32_t hw_idx = hw ? (((hw - ev_base) / 16u) & (FUXI_IPA_RING_COUNT - 1u))
                                   : fuxi_ipa_dp.cmd_ev_cons;
        int done = 0;
        while (fuxi_ipa_dp.cmd_ev_cons != hw_idx) {
            const uint32_t ei = fuxi_ipa_dp.cmd_ev_cons;
            struct fuxi_gsi_event *ev = &fuxi_ipa_dp.cmd_ev[ei];
            fuxi_dp_dcache_clean(ev, sizeof *ev);
            const uint32_t tre_idx = ((uint32_t)ev->xfer_ptr - tre_base) / 16u;
            if (ev->chid == FUXI_IPA_V55_CMD_CH && (tre_idx & (FUXI_IPA_RING_COUNT - 1u)) == want_tre)
                done = 1;
            fuxi_ipa_dp.cmd_ev_cons = (ei + 1u) & (FUXI_IPA_RING_COUNT - 1u);
            const uint64_t ev_db = fuxi_ipa_dp.cmd_ev_pa + (uint64_t)ei * 16u;
            fuxi_dp_wr(gsi, FUXI_GSI_EV_DOORBELL_0(FUXI_IPA_V55_CMD_EV), (uint32_t)ev_db);
        }
        if (done) return 0;
        for (volatile unsigned d = 0; d < 200u; ++d) {}
    }
    printf("FUXI_MODEM: ipa-data cmd timeout (n=%u op0=%#x) ch12=%#x ev2_wp=%#x err=%#x\n",
           count, cmds[0].opcode,
           fuxi_dp_rd(gsi, FUXI_GSI_CH_CNTXT_0(FUXI_IPA_V55_CMD_CH)),
           fuxi_dp_rd(gsi, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_CMD_EV)),
           fuxi_dp_rd(gsi, FUXI_GSI_ERROR_LOG));
    return -2;
}

static inline void fuxi_ipa_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void fuxi_ipa_le32(uint8_t *p, uint32_t v) { fuxi_ipa_le16(p, (uint16_t)v); fuxi_ipa_le16(p + 2, (uint16_t)(v >> 16)); }
static inline void fuxi_ipa_le64(uint8_t *p, uint64_t v) { fuxi_ipa_le32(p, (uint32_t)v); fuxi_ipa_le32(p + 4, (uint32_t)(v >> 32)); }

static struct fuxi_ipa_immd_cmd fuxi_ipa_mk_table_init(uint16_t opcode, uint32_t mem_off,
                                                       uint32_t nh_off, uint32_t nh_sz, uint64_t nh_pa,
                                                       uint32_t h_off, uint32_t h_sz, uint64_t h_pa)
{
    struct fuxi_ipa_immd_cmd c;
    memset(&c, 0, sizeof c);
    c.opcode = opcode;
    c.len = 24u;
    const uint64_t flags = ((uint64_t)(h_sz & 0xfffu)) |
                           ((uint64_t)((mem_off + h_off) & 0xffffu) << 12) |
                           ((uint64_t)(nh_sz & 0xfffu) << 28) |
                           ((uint64_t)((mem_off + nh_off) & 0xffffu) << 40);
    fuxi_ipa_le64(c.payload + 0u, h_pa);
    fuxi_ipa_le64(c.payload + 8u, flags);
    fuxi_ipa_le64(c.payload + 16u, nh_pa);
    return c;
}

static struct fuxi_ipa_immd_cmd fuxi_ipa_mk_dma_smem(uint32_t mem_off, uint32_t off, uint16_t sz, uint64_t sys_pa)
{
    struct fuxi_ipa_immd_cmd c;
    memset(&c, 0, sizeof c);
    c.opcode = FUXI_IPA_CMD_DMA_SHARED_MEM;
    c.len = 16u;
    fuxi_ipa_le16(c.payload + 2u, sz);
    fuxi_ipa_le16(c.payload + 4u, (uint16_t)(mem_off + off));
    fuxi_ipa_le16(c.payload + 6u, 0u); /* direction 0 = toward IPA */
    fuxi_ipa_le64(c.payload + 8u, sys_pa);
    return c;
}

/* Mainline ipa_setup() middle: AP_COMMAND_TX (ep 14 / ch 12) + HDR_INIT_LOCAL + ipa_table_setup + cache_cfg + ROUTE */
static int fuxi_ipa_table_setup(void)
{
    const vm_offset_t r = fuxi_ipa_dp.ipa_reg;
    const vm_offset_t gsi = fuxi_ipa_dp.gsi_reg;
    const uint32_t smem = fuxi_dp_rd(r, FUXI_IPA_REG_SHARED_MEM_SIZE);
    const uint32_t mem_off = 8u * (smem >> 16);
    if (smem == 0u || smem == 0xffffffffu || mem_off + 0x1b40u > 0xffffu) {
        printf("FUXI_MODEM: ipa-data table skip: bad SHARED_MEM_SIZE=%#x\n", smem);
        return -1;
    }

    /* 1. Program AP_COMMAND_TX (ep 14): IPA_DMA(3) -> AP_LAN_RX(16), IPA_SEQ_DMA(0), SRC_UL(0) */
    fuxi_dp_wr(r, FUXI_IPA_ENDP_RSRC_GRP(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_CFG(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_NAT(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR_EXT(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_MODE(FUXI_IPA_V55_CMD_EP), 3u | (FUXI_IPA_V55_LAN_RX_EP << 4));
    fuxi_dp_wr(r, FUXI_IPA_ENDP_AGGR(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_DEAGGR(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_SEQ(FUXI_IPA_V55_CMD_EP), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_STATUS(FUXI_IPA_V55_CMD_EP), 0u);
    __asm__ volatile("dsb sy" ::: "memory");

    /* 2. Allocate and start AP_COMMAND_TX (ch 12, ev 2, tlv 20) */
    int rc = fuxi_gsi_setup_pair(gsi, FUXI_IPA_V55_CMD_CH, FUXI_IPA_V55_CMD_EV, 1, 20u,
                                 fuxi_ipa_dp.cmd_tre_pa, fuxi_ipa_dp.cmd_ev_pa);
    if (rc) { printf("FUXI_MODEM: ipa-data cmd ch12 alloc=%d\n", rc); return rc; }
    rc = fuxi_gsi_start(gsi, FUXI_IPA_V55_CMD_CH);
    if (rc) { printf("FUXI_MODEM: ipa-data cmd ch12 start=%d\n", rc); return rc; }

    /* 3. Populate 128-byte-aligned table area (ipa_table.c:743-759, IPA v5.0+ bitmap NOT shifted):
       qword[0] = 0 (zero rule); qword[1] = filtered bitmap (ep 2, 12, 15 = 0x9004); qword[2..20] = table_pa. */
    const uint64_t filtered = (1ull << 2) | (1ull << 12) | (1ull << 15);
    fuxi_ipa_le64(fuxi_ipa_dp.table_va + 0u, 0ull);
    fuxi_ipa_le64(fuxi_ipa_dp.table_va + 8u, filtered);
    for (uint32_t i = 0; i < 19u; ++i)
        fuxi_ipa_le64(fuxi_ipa_dp.table_va + 16u + 8u * i, fuxi_ipa_dp.table_pa);
    fuxi_dp_dcache_clean(fuxi_ipa_dp.table_va, 256u);

    /* 4. HDR_INIT_LOCAL (MODEM_HEADER 0x1708 + AP_HEADER 0x1948, total 0x420) */
    struct fuxi_ipa_immd_cmd hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.opcode = FUXI_IPA_CMD_HDR_INIT_LOCAL;
    hdr.len = 16u;
    fuxi_ipa_le64(hdr.payload + 0u, fuxi_ipa_dp.zero_pa);
    fuxi_ipa_le32(hdr.payload + 8u, (0x420u & 0xfffu) | (((mem_off + 0x1708u) & 0xffffu) << 12));
    rc = fuxi_ipa_cmd_run(&hdr, 1u);
    if (rc) { printf("FUXI_MODEM: ipa-data HDR_INIT_LOCAL rc=%d\n", rc); return rc; }

    /* 5. ipa_table_setup (8 TREs): V4/V6 route (0x98 = 19 entries) + V4/V6 filter (0x20 = bitmap+3) + zero tails (0x58) */
    const uint64_t flt_pa = fuxi_ipa_dp.table_pa + 8u;
    const uint64_t rt_pa  = fuxi_ipa_dp.table_pa + 16u;
    struct fuxi_ipa_immd_cmd tbl[8];
    tbl[0] = fuxi_ipa_mk_table_init(FUXI_IPA_CMD_V4_ROUTING_INIT, mem_off, 0x1528u, 0x98u, rt_pa, 0x1488u, 0x98u, rt_pa);
    tbl[1] = fuxi_ipa_mk_table_init(FUXI_IPA_CMD_V6_ROUTING_INIT, mem_off, 0x1668u, 0x98u, rt_pa, 0x15c8u, 0x98u, rt_pa);
    tbl[2] = fuxi_ipa_mk_table_init(FUXI_IPA_CMD_V4_FILTER_INIT,  mem_off, 0x1308u, 0x20u, flt_pa, 0x1288u, 0x20u, flt_pa);
    tbl[3] = fuxi_ipa_mk_dma_smem(mem_off, 0x1308u + 0x20u, 0x58u, fuxi_ipa_dp.zero_pa);
    tbl[4] = fuxi_ipa_mk_dma_smem(mem_off, 0x1288u + 0x20u, 0x58u, fuxi_ipa_dp.zero_pa);
    tbl[5] = fuxi_ipa_mk_table_init(FUXI_IPA_CMD_V6_FILTER_INIT,  mem_off, 0x1408u, 0x20u, flt_pa, 0x1388u, 0x20u, flt_pa);
    tbl[6] = fuxi_ipa_mk_dma_smem(mem_off, 0x1408u + 0x20u, 0x58u, fuxi_ipa_dp.zero_pa);
    tbl[7] = fuxi_ipa_mk_dma_smem(mem_off, 0x1388u + 0x20u, 0x58u, fuxi_ipa_dp.zero_pa);
    rc = fuxi_ipa_cmd_run(tbl, 8u);
    if (rc) { printf("FUXI_MODEM: ipa-data table_setup rc=%d\n", rc); return rc; }

    /* 6. Zero filter/router cache cfg (ipa_table_config) + flush cache + set default ROUTE -> AP_LAN_RX (16) */
    fuxi_dp_wr(r, FUXI_IPA_ENDP_FILTER_CACHE(2u), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_FILTER_CACHE(12u), 0u);
    fuxi_dp_wr(r, FUXI_IPA_ENDP_FILTER_CACHE(15u), 0u);
    for (uint32_t id = 0; id < 19u; ++id) fuxi_dp_wr(r, FUXI_IPA_ENDP_ROUTER_CACHE(id), 0u);
    const uint32_t old_route = fuxi_dp_rd(r, FUXI_IPA_REG_ROUTE);
    const uint32_t new_route = FUXI_IPA_V55_LAN_RX_EP | (FUXI_IPA_V55_LAN_RX_EP << 8);
    fuxi_dp_wr(r, FUXI_IPA_REG_ROUTE, new_route);
    __asm__ volatile("dsb sy" ::: "memory");
    /* 12-13 (Claude + Gemini): the default and fragment routes name AP_LAN_RX (ep 16), but this driver never starts its
       channel 13 (Linux ipa_data-v5.5.c starts it with 8 KiB aggregated status buffers). A packet routed there could
       not leave the IPA and backed the modem up: runs with fuxi-ipa-data=1 lost the modem (SMEM 421 "SFR Init: wdog")
       85-360 s in, runs without it never did. Drop at once on ep 16 instead, in the order Linux uses
       (ipa_endpoint_modem_hol_block_clear_all: disable, timer 0, enable). fuxi-ipa-holb=0 keeps the old behaviour. */
    {
        extern int PE_parse_boot_argn(const char *, void *, int);
        uint32_t holb = 1;
        PE_parse_boot_argn("fuxi-ipa-holb", &holb, sizeof holb);
        if (holb) {
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_EN(FUXI_IPA_V55_LAN_RX_EP), 0u);
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_TIMER(FUXI_IPA_V55_LAN_RX_EP), 0u);
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_EN(FUXI_IPA_V55_LAN_RX_EP), 1u);
            __asm__ volatile("dsb sy" ::: "memory");
        }
        printf("FUXI_MODEM: ipa-data ep %u holb %s (en %#x timer %#x)\n", FUXI_IPA_V55_LAN_RX_EP, holb ? "drop" : "off",
               fuxi_dp_rd(r, FUXI_IPA_ENDP_HOLB_EN(FUXI_IPA_V55_LAN_RX_EP)),
               fuxi_dp_rd(r, FUXI_IPA_ENDP_HOLB_TIMER(FUXI_IPA_V55_LAN_RX_EP)));
    }

    struct fuxi_ipa_immd_cmd fl;
    memset(&fl, 0, sizeof fl);
    fl.opcode = FUXI_IPA_CMD_REGISTER_WRITE; /* clear_option=0 (hps) */
    fl.len = 16u;
    fuxi_ipa_le16(fl.payload + 0u, 0u);
    fuxi_ipa_le16(fl.payload + 2u, (uint16_t)FUXI_IPA_REG_CACHE_FLUSH);
    fuxi_ipa_le32(fl.payload + 4u, 0x11u); /* ROUTER_CACHE | FILTER_CACHE */
    fuxi_ipa_le32(fl.payload + 8u, 0x11u);
    rc = fuxi_ipa_cmd_run(&fl, 1u);

    printf("FUXI_MODEM: ipa-data table setup rc=%d mem_off=%#x ROUTE %#x->%#x\n",
           rc, mem_off, old_route, fuxi_dp_rd(r, FUXI_IPA_REG_ROUTE));
    return rc;
}

/* 12-13 (Claude + Gemini): the two steps of mainline ipa_config() this driver skipped, values from torvalds/linux
   ipa_main.c ipa_hardware_config_comp/_qsb and ipa_data-v5.5.c resource limits; offsets from reg/ipa_reg-v5.5.c.
   Every bb1..bb5 run lost the modem with the uplink ring full. fuxi-ipa-hwcfg=0 keeps the boot values. */
static void fuxi_ipa_hw_config(vm_offset_t r)
{
    uint32_t on = 0u; /* 12-13: stepIpaHw (FuxiModemProbe.cpp, sheng-ipa-hw=1) already does all of this; bb6 showed it */
    PE_parse_boot_argn("fuxi-ipa-hwcfg", &on, sizeof on);
#define FUXI_LIM(xmin, xmax, ymin, ymax) \
    ((uint32_t)(xmin) | ((uint32_t)(xmax) << 8) | ((uint32_t)(ymin) << 16) | ((uint32_t)(ymax) << 24))
    /* {offset, value}: source resource types 0..4 (groups 01/23/45), destination types 0..2 (01/23/45/67) */
    static const uint32_t lim[][2] = {
        {0x500u, FUXI_LIM(3, 9, 4, 10)},   {0x504u, 0u}, {0x508u, FUXI_LIM(1, 63, 0, 63)},
        {0x520u, FUXI_LIM(9, 9, 12, 12)},  {0x524u, 0u}, {0x528u, FUXI_LIM(10, 10, 0, 0)},
        {0x540u, FUXI_LIM(9, 9, 24, 24)},  {0x544u, 0u}, {0x548u, FUXI_LIM(20, 20, 0, 0)},
        {0x560u, FUXI_LIM(0, 63, 0, 63)},  {0x564u, 0u}, {0x568u, FUXI_LIM(1, 63, 0, 63)},
        {0x580u, FUXI_LIM(22, 22, 16, 16)}, {0x584u, 0u}, {0x588u, FUXI_LIM(16, 16, 0, 0)},
        {0x600u, FUXI_LIM(6, 6, 5, 5)},    {0x604u, 0u}, {0x608u, 0u}, {0x60cu, FUXI_LIM(39, 39, 0, 0)},
        {0x620u, FUXI_LIM(0, 3, 0, 3)},    {0x624u, 0u}, {0x628u, 0u}, {0x62cu, 0u},
        {0x640u, FUXI_LIM(0, 63, 0, 63)},  {0x644u, 0u}, {0x648u, 0u}, {0x64cu, 0u},
    };
#undef FUXI_LIM
    printf("FUXI_MODEM: ipa-data hwcfg %s, boot values: comp %#x qsb %#x/%#x src %#x %#x %#x %#x %#x dst %#x %#x %#x\n",
           on ? "on" : "off", fuxi_dp_rd(r, 0x48u), fuxi_dp_rd(r, 0x70u), fuxi_dp_rd(r, 0x74u),
           fuxi_dp_rd(r, 0x500u), fuxi_dp_rd(r, 0x520u), fuxi_dp_rd(r, 0x540u), fuxi_dp_rd(r, 0x560u),
           fuxi_dp_rd(r, 0x580u), fuxi_dp_rd(r, 0x600u), fuxi_dp_rd(r, 0x60cu), fuxi_dp_rd(r, 0x620u));
    if (!on) return;
    fuxi_dp_wr(r, 0x48u, fuxi_dp_rd(r, 0x48u) | (1u << 7) | (1u << 8)); /* GSI_MULTI_INORDER_RD/WR_DIS */
    fuxi_dp_wr(r, 0x70u, 0u);                 /* QSB_MAX_WRITES: unlimited */
    fuxi_dp_wr(r, 0x74u, 12u | (8u << 4));    /* QSB_MAX_READS: DDR 12, PCIe 8 */
    for (unsigned i = 0; i < sizeof lim / sizeof lim[0]; ++i) fuxi_dp_wr(r, lim[i][0], lim[i][1]);
    __asm__ volatile("dsb sy" ::: "memory");
    printf("FUXI_MODEM: ipa-data hwcfg written: comp %#x src %#x dst %#x %#x\n",
           fuxi_dp_rd(r, 0x48u), fuxi_dp_rd(r, 0x500u), fuxi_dp_rd(r, 0x600u), fuxi_dp_rd(r, 0x60cu));
}

static void fuxi_ipa_data_setup(void)
{
    const int mode = fuxi_ipa_data_wanted();
    if (!mode || fuxi_ipa_dp.tried) return;
    fuxi_ipa_dp.tried = 1;
    fuxi_ipa_dp.ipa_reg = ml_io_map(0x03f40000ull, 0x10000u);
    fuxi_ipa_dp.gsi_reg = ml_io_map(0x03e04000ull, 0xfc000u);
    if (!fuxi_ipa_dp.ipa_reg || !fuxi_ipa_dp.gsi_reg) {
        printf("FUXI_MODEM: ipa-data map failed\n");
        return;
    }
    if (!(fuxi_dp_rd(fuxi_ipa_dp.gsi_reg, FUXI_GSI_STATUS_V50) & 1u)) {
        printf("FUXI_MODEM: ipa-data skipped: GSI_STATUS=0\n");
        return;
    }
    /* Single contiguous DMA slab: 4KB data rings + 4KB cmd/table/zero + 16 TX bufs (32KB) + 16 RX bufs (32KB) = 72KB */
    const size_t total = 8192u + 2u * FUXI_IPA_RING_COUNT * FUXI_IPA_BUF_BYTES;
    fuxi_ipa_dp.dma_virt = (uint8_t *)fuxi_ipa_dma_alloc(total, &fuxi_ipa_dp.dma_phys);
    if (!fuxi_ipa_dp.dma_virt) {
        printf("FUXI_MODEM: ipa-data dma alloc(%zu) failed\n", total);
        return;
    }
    memset(fuxi_ipa_dp.dma_virt, 0, total);
    fuxi_dp_dcache_clean(fuxi_ipa_dp.dma_virt, total);

    fuxi_ipa_dp.tx_tre     = (struct fuxi_gsi_tre   *)(fuxi_ipa_dp.dma_virt + 0x000u);
    fuxi_ipa_dp.tx_tre_pa  = fuxi_ipa_dp.dma_phys + 0x000u;
    fuxi_ipa_dp.rx_tre     = (struct fuxi_gsi_tre   *)(fuxi_ipa_dp.dma_virt + 0x400u);
    fuxi_ipa_dp.rx_tre_pa  = fuxi_ipa_dp.dma_phys + 0x400u;
    fuxi_ipa_dp.tx_ev      = (struct fuxi_gsi_event *)(fuxi_ipa_dp.dma_virt + 0x800u);
    fuxi_ipa_dp.tx_ev_pa   = fuxi_ipa_dp.dma_phys + 0x800u;
    fuxi_ipa_dp.rx_ev      = (struct fuxi_gsi_event *)(fuxi_ipa_dp.dma_virt + 0xc00u);
    fuxi_ipa_dp.rx_ev_pa   = fuxi_ipa_dp.dma_phys + 0xc00u;
    fuxi_ipa_dp.cmd_tre    = (struct fuxi_gsi_tre   *)(fuxi_ipa_dp.dma_virt + 0x1000u);
    fuxi_ipa_dp.cmd_tre_pa = fuxi_ipa_dp.dma_phys + 0x1000u;
    fuxi_ipa_dp.cmd_ev     = (struct fuxi_gsi_event *)(fuxi_ipa_dp.dma_virt + 0x1100u);
    fuxi_ipa_dp.cmd_ev_pa  = fuxi_ipa_dp.dma_phys + 0x1100u;
    fuxi_ipa_dp.cmd_pl     = fuxi_ipa_dp.dma_virt + 0x1200u;
    fuxi_ipa_dp.cmd_pl_pa  = fuxi_ipa_dp.dma_phys + 0x1200u;
    fuxi_ipa_dp.table_va   = fuxi_ipa_dp.dma_virt + 0x1400u; /* 1024-byte aligned (>= 128 B) */
    fuxi_ipa_dp.table_pa   = fuxi_ipa_dp.dma_phys + 0x1400u;
    fuxi_ipa_dp.zero_va    = fuxi_ipa_dp.dma_virt + 0x1800u; /* 2048 B zero buffer */
    fuxi_ipa_dp.zero_pa    = fuxi_ipa_dp.dma_phys + 0x1800u;
    fuxi_ipa_dp.tx_bufs    = fuxi_ipa_dp.dma_virt + 0x2000u;
    fuxi_ipa_dp.tx_bufs_pa = fuxi_ipa_dp.dma_phys + 0x2000u;
    fuxi_ipa_dp.rx_bufs    = fuxi_ipa_dp.tx_bufs + FUXI_IPA_RING_COUNT * FUXI_IPA_BUF_BYTES;
    fuxi_ipa_dp.rx_bufs_pa = fuxi_ipa_dp.tx_bufs_pa + FUXI_IPA_RING_COUNT * FUXI_IPA_BUF_BYTES;

    if (mode == 1) fuxi_ipa_hw_config(fuxi_ipa_dp.ipa_reg);

    /* Program AP_MODEM_TX (ep 2) & AP_MODEM_RX (ep 23) matching mainline ipa_endpoint.c + ipa_reg.h */
    if (mode == 1 || mode == 2 || mode == 4 || mode == 5) {
        const vm_offset_t r = fuxi_ipa_dp.ipa_reg;
        /* TX ep 2: SRC_UL=0, QMAP 4B hdr, HDR_OFST_METADATA=0 (ipa_endpoint.c:817), HDR_ENDIANNESS=1 only */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_RSRC_GRP(FUXI_IPA_V55_TX_EP), 0u);
        fuxi_dp_wr(r, FUXI_IPA_ENDP_CFG(FUXI_IPA_V55_TX_EP), 0u);
        fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR(FUXI_IPA_V55_TX_EP), 4u | (1u << 6)); /* len=4, meta_valid, meta_off=0 */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR_EXT(FUXI_IPA_V55_TX_EP), 1u); /* HDR_ENDIANNESS only on TX */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_MODE(FUXI_IPA_V55_TX_EP), 0u); /* IPA_BASIC */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_AGGR(FUXI_IPA_V55_TX_EP), 0u);
        {   /* 12-13 Gemini/Claude: mainline ipa_endpoint_init_deaggr() writes ENDP_INIT_DEAGGR = 0 on every TX endpoint
             * (MAX_PACKET_LEN 0 = not enforced) and ipa_endpoint_init_nat() writes NAT bypass (0); we wrote neither, so
             * whatever the boot chain left stayed. bb2 died a second after the first 1420-byte uplink packets. */
            const uint32_t deaggr0 = fuxi_dp_rd(r, FUXI_IPA_ENDP_DEAGGR(FUXI_IPA_V55_TX_EP));
            const uint32_t nat0 = fuxi_dp_rd(r, FUXI_IPA_ENDP_NAT(FUXI_IPA_V55_TX_EP));
            fuxi_dp_wr(r, FUXI_IPA_ENDP_DEAGGR(FUXI_IPA_V55_TX_EP), 0u);
            fuxi_dp_wr(r, FUXI_IPA_ENDP_NAT(FUXI_IPA_V55_TX_EP), 0u);
            printf("FUXI_MODEM: ipa-data tx ep %u deaggr %#x -> %#x, nat %#x -> %#x\n", FUXI_IPA_V55_TX_EP, deaggr0,
                   fuxi_dp_rd(r, FUXI_IPA_ENDP_DEAGGR(FUXI_IPA_V55_TX_EP)), nat0, fuxi_dp_rd(r, FUXI_IPA_ENDP_NAT(FUXI_IPA_V55_TX_EP)));
        }
        fuxi_dp_wr(r, FUXI_IPA_ENDP_SEQ(FUXI_IPA_V55_TX_EP), 0x04u); /* IPA_SEQ_2_PASS_SKIP_LAST_UC = 0x04 (ipa_reg.h) */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_STATUS(FUXI_IPA_V55_TX_EP), 1u | (21u << 1)); /* STATUS_EN + MODEM_AP_RX ep 21 */
        {   /* 12-13 (Gemini): fuxi-ipa-txstatus=0 stops the status packets toward the modem, for one A/B run */
            uint32_t txs = 1u;
            PE_parse_boot_argn("fuxi-ipa-txstatus", &txs, sizeof txs);
            if (!txs) fuxi_dp_wr(r, FUXI_IPA_ENDP_STATUS(FUXI_IPA_V55_TX_EP), 0u);
            printf("FUXI_MODEM: ipa-data tx ep status %#x\n", fuxi_dp_rd(r, FUXI_IPA_ENDP_STATUS(FUXI_IPA_V55_TX_EP)));
        }

        /* RX ep 23: DST_DL=1, QMAP 4B hdr (meta_off=1, pkt_size_off=2, metadata_mask=be32(0x00ff0000)) */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_RSRC_GRP(FUXI_IPA_V55_RX_EP), 1u);
        fuxi_dp_wr(r, FUXI_IPA_ENDP_CFG(FUXI_IPA_V55_RX_EP), 0u);
        fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR(FUXI_IPA_V55_RX_EP),
                   4u | (1u << 6) | (1u << 7) | (1u << 19) | (2u << 20)); /* len=4, meta@1, pkt_size@2 */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR_EXT(FUXI_IPA_V55_RX_EP),
                   1u | (1u << 1) | (1u << 3)); /* HDR_ENDIANNESS | PAD_VALID | PAYLOAD_LEN_INC_PADDING */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_HDR_MMASK(FUXI_IPA_V55_RX_EP), 0x0000ff00u); /* cpu_to_be32(0x00ff0000) */
        fuxi_dp_wr(r, FUXI_IPA_ENDP_AGGR(FUXI_IPA_V55_RX_EP), 0u);
        fuxi_dp_wr(r, FUXI_IPA_ENDP_STATUS(FUXI_IPA_V55_RX_EP), 0u);
        if (FUXI_IPA_V55_RX_EP == 24u) {
            /* 12-13 (Gemini): ep 23 is COAL_CONS in the downstream map and no channel is started for it; drop at once
               there as on ep 16, so nothing sent to it can back the IPA up. */
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_EN(23u), 0u);
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_TIMER(23u), 0u);
            fuxi_dp_wr(r, FUXI_IPA_ENDP_HOLB_EN(23u), 1u);
            printf("FUXI_MODEM: ipa-data ep 23 holb drop (en %#x timer %#x)\n",
                   fuxi_dp_rd(r, FUXI_IPA_ENDP_HOLB_EN(23u)), fuxi_dp_rd(r, FUXI_IPA_ENDP_HOLB_TIMER(23u)));
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }

    fuxi_gsi_dump_hw(fuxi_ipa_dp.gsi_reg, "pre");
    int rc_tx = 0, rc_rx = 0, rc_tbl = 0;
    if (mode == 1 || mode == 3 || mode == 4 || mode == 5 || mode == 7) {
        fuxi_gsi_irq_setup(fuxi_ipa_dp.gsi_reg);
        if (mode == 1 || mode == 7)
            rc_tbl = fuxi_ipa_table_setup();
        if (mode != 5 && mode != 7)
            rc_tx = fuxi_gsi_setup_pair(fuxi_ipa_dp.gsi_reg, FUXI_IPA_V55_TX_CH, FUXI_IPA_V55_TX_EV, 1, 25u,
                                        fuxi_ipa_dp.tx_tre_pa, fuxi_ipa_dp.tx_ev_pa);
        if (mode != 4 && mode != 7)
            rc_rx = fuxi_gsi_setup_pair(fuxi_ipa_dp.gsi_reg, FUXI_IPA_V55_RX_CH, FUXI_IPA_V55_RX_EV, 0, 9u,
                                        fuxi_ipa_dp.rx_tre_pa, fuxi_ipa_dp.rx_ev_pa);
    }
    printf("FUXI_MODEM: ipa-data mode=%d tbl=%d gsi allocate tx(ch11)=%d rx(ch1)=%d dma=%#llx (before 0x21; start waits for 0x35)\n",
           mode, rc_tbl, rc_tx, rc_rx, (unsigned long long)fuxi_ipa_dp.dma_phys);
    fuxi_ipa_dp.allocated = (mode == 1 && rc_tx == 0 && rc_rx == 0);
}

/* data4/data6: called when the modem's DRIVER_INIT_COMPLETE (0x35) has been answered, as mainline ipa_modem_start. */
static void fuxi_ipa_data_start(void)
{
    if (fuxi_ipa_dp.gsi_reg && (fuxi_ipa_data_wanted() == 4 || fuxi_ipa_data_wanted() == 6))
        fuxi_gsi_dump_hw(fuxi_ipa_dp.gsi_reg, "post35");
    if (!fuxi_ipa_dp.allocated || fuxi_ipa_dp.ready) return;
    const int rc_tx = fuxi_gsi_start(fuxi_ipa_dp.gsi_reg, FUXI_IPA_V55_TX_CH);
    const int rc_rx = fuxi_gsi_start(fuxi_ipa_dp.gsi_reg, FUXI_IPA_V55_RX_CH);
    printf("FUXI_MODEM: ipa-data gsi start tx(ch11)=%d rx(ch1)=%d\n", rc_tx, rc_rx);
    if (rc_tx || rc_rx) return;

    /* Pre-post FUXI_IPA_RING_COUNT-1 RX buffers on ch 1 */
    for (uint32_t i = 0; i < FUXI_IPA_RING_COUNT - 1u; ++i) {
        fuxi_ipa_dp.rx_tre[i].addr = fuxi_ipa_dp.rx_bufs_pa + (uint64_t)i * FUXI_IPA_BUF_BYTES;
        fuxi_ipa_dp.rx_tre[i].len_opcode = FUXI_IPA_BUF_BYTES;
        fuxi_ipa_dp.rx_tre[i].reserved = 0;
        fuxi_ipa_dp.rx_tre[i].flags = (1u << 9) | (2u << 16); /* IEOT | GSI_RE_XFER */
    }
    fuxi_dp_dcache_clean(fuxi_ipa_dp.rx_tre, FUXI_IPA_RING_COUNT * sizeof(struct fuxi_gsi_tre));
    fuxi_ipa_dp.rx_prod = FUXI_IPA_RING_COUNT - 1u;
    const uint64_t rx_db = fuxi_ipa_dp.rx_tre_pa + (uint64_t)fuxi_ipa_dp.rx_prod * 16u;
    fuxi_dp_wr(fuxi_ipa_dp.gsi_reg, FUXI_GSI_CH_DOORBELL_0(FUXI_IPA_V55_RX_CH), (uint32_t)rx_db);
    fuxi_ipa_dp.ready = 1;
}

static void fuxi_ipa_tx_drain(void)
{
    const vm_offset_t gsi = fuxi_ipa_dp.gsi_reg;
    const uint32_t ev_base = (uint32_t)fuxi_ipa_dp.tx_ev_pa;
    const uint32_t hw = fuxi_dp_rd(gsi, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_TX_EV));
    if (!hw) return;
    const uint32_t hw_idx = ((hw - ev_base) / 16u) & (FUXI_IPA_RING_COUNT - 1u);
    while (fuxi_ipa_dp.tx_ev_cons != hw_idx) {
        const uint32_t ei = fuxi_ipa_dp.tx_ev_cons;
        fuxi_ipa_dp.tx_ev_cons = (ei + 1u) & (FUXI_IPA_RING_COUNT - 1u);
        if (fuxi_ipa_dp.tx_inflight) fuxi_ipa_dp.tx_inflight--;
        const uint64_t ev_db = fuxi_ipa_dp.tx_ev_pa + (uint64_t)ei * 16u;
        fuxi_dp_wr(gsi, FUXI_GSI_EV_DOORBELL_0(FUXI_IPA_V55_TX_EV), (uint32_t)ev_db);
    }
}

static int fuxi_ipa_data_send(uint32_t mux, const uint8_t *ip, uint32_t length)
{
    if (!fuxi_ipa_dp.ready || !ip || !length || length + 4u > FUXI_IPA_BUF_BYTES) return ENETDOWN;
    fuxi_ipa_tx_drain();
    if (fuxi_ipa_dp.tx_inflight >= FUXI_IPA_RING_COUNT - 1u) return EBUSY;
    const uint32_t idx = fuxi_ipa_dp.tx_prod & (FUXI_IPA_RING_COUNT - 1u);
    uint8_t *buf = fuxi_ipa_dp.tx_bufs + (size_t)idx * FUXI_IPA_BUF_BYTES;
    /* 4-byte QMAP header: byte0=cd(0)|pad(0), byte1=mux_id, bytes2..3=be16(payload_len) */
    buf[0] = 0u;
    buf[1] = (uint8_t)mux;
    buf[2] = (uint8_t)(length >> 8);
    buf[3] = (uint8_t)(length & 0xffu);
    memcpy(buf + 4u, ip, length);
    fuxi_dp_dcache_clean(buf, length + 4u);

    fuxi_ipa_dp.tx_tre[idx].addr = fuxi_ipa_dp.tx_bufs_pa + (uint64_t)idx * FUXI_IPA_BUF_BYTES;
    fuxi_ipa_dp.tx_tre[idx].len_opcode = (uint16_t)(length + 4u);
    fuxi_ipa_dp.tx_tre[idx].reserved = 0;
    fuxi_ipa_dp.tx_tre[idx].flags = (1u << 9) | (2u << 16); /* IEOT | GSI_RE_XFER */
    fuxi_dp_dcache_clean(&fuxi_ipa_dp.tx_tre[idx], sizeof(struct fuxi_gsi_tre));

    fuxi_ipa_dp.tx_prod = (fuxi_ipa_dp.tx_prod + 1u) & (FUXI_IPA_RING_COUNT - 1u);
    fuxi_ipa_dp.tx_inflight++;
    const uint64_t db = fuxi_ipa_dp.tx_tre_pa + (uint64_t)fuxi_ipa_dp.tx_prod * 16u;
    fuxi_dp_wr(fuxi_ipa_dp.gsi_reg, FUXI_GSI_CH_DOORBELL_0(FUXI_IPA_V55_TX_CH), (uint32_t)db);
    fuxi_ipa_dp.tx_ok++;
    return 0;
}

static void fuxi_ipa_data_poll(void (*receiver)(uint32_t, const uint8_t *, uint32_t, uint32_t))
{
    if (!fuxi_ipa_dp.ready) return;
    fuxi_ipa_tx_drain();
    /* Drain RX event ring */
    for (unsigned budget = 0; budget < 16u; ++budget) {
        /* 12-14 Claude, ported from hakios gsi_pop_event_ex (GIT-LINCC/nx789j-hakios-ios26 hakios_ipa_v55.c) and Linux
           gsi_channel_poll: the hardware's event write pointer (EV_CNTXT_4) says which events are new, and the CPU never writes
           the event ring. The old loop zeroed each 16-byte event and wrote its 64-byte cache line back, which also wrote back
           stale zeros over up to three neighbouring events the GSI had just put there; the loop then stopped on the zeroed slot
           for ever (bb14: rx_ok frozen at 2325, RX channel RP == WP, event slot zero while the GSI had filled the ring). */
        const uint32_t ev_i = fuxi_ipa_dp.rx_ev_cons & (FUXI_IPA_RING_COUNT - 1u);
        const uint32_t hw_wp = fuxi_dp_rd(fuxi_ipa_dp.gsi_reg, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_RX_EV));
        const uint32_t ev_base = (uint32_t)fuxi_ipa_dp.rx_ev_pa;
        if (hw_wp < ev_base || hw_wp >= ev_base + FUXI_IPA_RING_COUNT * 16u || ((hw_wp - ev_base) & 15u)) break;
        if (ev_i == (hw_wp - ev_base) / 16u) break;
        struct fuxi_gsi_event *ev = &fuxi_ipa_dp.rx_ev[ev_i];
        fuxi_dp_dcache_clean(ev, sizeof *ev);   /* dc civac on a line the CPU never dirties: invalidate only */

        const uint32_t tre_idx = (uint32_t)((ev->xfer_ptr - fuxi_ipa_dp.rx_tre_pa) / 16u);
        const uint32_t total_len = ev->len;
        /* 12-14 Claude, as hakios gsi_pop_event_ex: only an event whose transfer pointer is an aligned TRE of our ring
           completed a buffer; any other event gives none back, so the ring never gets a 16th TRE over one the GSI owns. */
        const int tre_ok = ev->xfer_ptr >= fuxi_ipa_dp.rx_tre_pa &&
                            ev->xfer_ptr < fuxi_ipa_dp.rx_tre_pa + FUXI_IPA_RING_COUNT * 16u &&
                            !((ev->xfer_ptr - fuxi_ipa_dp.rx_tre_pa) & 15u);
        if (!tre_ok) fuxi_ipa_dp.rx_bad_ev++;

        if (tre_idx < FUXI_IPA_RING_COUNT && total_len >= 4u && total_len <= FUXI_IPA_BUF_BYTES) {
            uint8_t *buf = fuxi_ipa_dp.rx_bufs + (size_t)tre_idx * FUXI_IPA_BUF_BYTES;
            fuxi_dp_dcache_clean(buf, total_len);
            fuxi_ipa_dp.rx_ok++;
            /* Walk QMAP frames in buffer */
            uint32_t off = 0;
            while (off + 4u <= total_len) {
                const uint8_t cd_pad = buf[off];
                const uint8_t mux = buf[off + 1u];
                const uint32_t plen = ((uint32_t)buf[off + 2u] << 8) | buf[off + 3u];
                off += 4u;
                if (!plen || off + plen > total_len) break;
                const uint32_t pad = cd_pad & 0x3fu;
                const uint32_t ip_len = (pad < plen) ? (plen - pad) : 0u;
                if (!(cd_pad & 0x80u) && ip_len >= 20u && receiver) {
                    const uint32_t ver = (uint32_t)(buf[off] >> 4);
                    if (ver == 4u || ver == 6u) {
                        receiver(mux, buf + off, ip_len, ver);
                        fuxi_ipa_dp.rx_frames++;
                    }
                }
                off += plen;
            }
        }
        if (tre_ok) {   /* 12-14 Claude: every completed TRE gives its buffer back, as hakios recycles each AP_MODEM_RX event whatever its
               length; before, an event with an odd length (0, overflow) kept its buffer out of the ring for ever. */
            /* Re-arm next free RX TRE slot monotonically (keeps 15 active buffers in 16-slot ring) */
            const uint32_t slot = fuxi_ipa_dp.rx_prod & (FUXI_IPA_RING_COUNT - 1u);
            fuxi_ipa_dp.rx_tre[slot].addr = fuxi_ipa_dp.rx_bufs_pa + (uint64_t)slot * FUXI_IPA_BUF_BYTES;
            fuxi_ipa_dp.rx_tre[slot].len_opcode = FUXI_IPA_BUF_BYTES;
            fuxi_ipa_dp.rx_tre[slot].reserved = 0;
            fuxi_ipa_dp.rx_tre[slot].flags = (1u << 9) | (2u << 16);
            fuxi_dp_dcache_clean(&fuxi_ipa_dp.rx_tre[slot], sizeof(struct fuxi_gsi_tre));
            fuxi_ipa_dp.rx_prod = (slot + 1u) & (FUXI_IPA_RING_COUNT - 1u);
            const uint64_t rx_db = fuxi_ipa_dp.rx_tre_pa + (uint64_t)fuxi_ipa_dp.rx_prod * 16u;
            fuxi_dp_wr(fuxi_ipa_dp.gsi_reg, FUXI_GSI_CH_DOORBELL_0(FUXI_IPA_V55_RX_CH), (uint32_t)rx_db);
        }

        fuxi_ipa_dp.rx_ev_cons = (fuxi_ipa_dp.rx_ev_cons + 1u) & (FUXI_IPA_RING_COUNT - 1u);
        const uint64_t ev_db = fuxi_ipa_dp.rx_ev_pa + (uint64_t)ev_i * 16u;
        fuxi_dp_wr(fuxi_ipa_dp.gsi_reg, FUXI_GSI_EV_DOORBELL_0(FUXI_IPA_V55_RX_EV), (uint32_t)ev_db);
    }
}

/* claude 12-13: cc3 dialled (WDS start ok, pdp_ip0 IPv4) and pdp_ip0 handed 689 packets down but got 0 back; nothing said
   whether the GSI took them. Every 10 s: software counters, the TX/RX channel and event ring contexts (state, RP/WP words)
   and the first TX/RX event slots in memory, so a TX the hardware never consumed shows apart from an RX that never came. */
static void fuxi_ipa_data_report(unsigned second)
{
    /* 12-13 (Claude): channel and event ring states every 10 s, so a stalled downlink shows whether GSI ch 1 stopped. */
    if (fuxi_ipa_dp.ready && !(second % 10u)) {
        const vm_offset_t g = fuxi_ipa_dp.gsi_reg;
        printf("FUXI_MODEM: ipa-gsi %u s: ch1 %#x ch11 %#x ev1 %#x ev0 %#x err %#x rx_prod %u rx_ev_cons %u\n", second,
               fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(1)), fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(11)),
               fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(1)), fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(0)),
               fuxi_dp_rd(g, FUXI_GSI_ERROR_LOG), fuxi_ipa_dp.rx_prod, fuxi_ipa_dp.rx_ev_cons);
    }
    /* 12-13 (Gemini): what the IPA's own microcontroller and interrupt status say when the uplink stops
       (ipa_uc.c struct ipa_uc_mem_area at UC_SHARED 0x1000; IPA_IRQ_STTS 0xc008, IPA_IRQ_UC 0xc01c). */
    if (fuxi_ipa_dp.ready && !(second % 10u)) {   /* every 10 s too: once a second flooded the serial log */
        static vm_offset_t sram;
        if (!sram) sram = ml_io_map(0x03f50000ull, 0x5000u);
        if (sram)
            printf("FUXI_MODEM: ipa-uc %u s: %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x irq %08x uc %08x\n", second,
                   fuxi_dp_rd(sram, 0x1000u), fuxi_dp_rd(sram, 0x1004u), fuxi_dp_rd(sram, 0x1008u), fuxi_dp_rd(sram, 0x100cu),
                   fuxi_dp_rd(sram, 0x1010u), fuxi_dp_rd(sram, 0x1014u), fuxi_dp_rd(sram, 0x1018u), fuxi_dp_rd(sram, 0x101cu),
                   fuxi_dp_rd(sram, 0x1020u), fuxi_dp_rd(sram, 0x1024u),
                   fuxi_dp_rd(fuxi_ipa_dp.ipa_reg, 0xc008u), fuxi_dp_rd(fuxi_ipa_dp.ipa_reg, 0xc01cu));
    }
    if (!fuxi_ipa_dp.ready || second % 10u) return;
    const vm_offset_t g = fuxi_ipa_dp.gsi_reg;
    const uint32_t tch = FUXI_IPA_V55_TX_CH, rch = FUXI_IPA_V55_RX_CH;
    printf("FUXI_MODEM: ipa-dp %u s: tx_ok %llu tx_err %llu rx_ok %llu rx_frames %llu tx_prod %u rx_prod %u rx_ev_cons %u err_log %#x bad_ev %llu\n",
           second, (unsigned long long)fuxi_ipa_dp.tx_ok, (unsigned long long)fuxi_ipa_dp.tx_err,
           (unsigned long long)fuxi_ipa_dp.rx_ok, (unsigned long long)fuxi_ipa_dp.rx_frames,
           fuxi_ipa_dp.tx_prod, fuxi_ipa_dp.rx_prod, fuxi_ipa_dp.rx_ev_cons, fuxi_dp_rd(g, FUXI_GSI_ERROR_LOG),
           (unsigned long long)fuxi_ipa_dp.rx_bad_ev);
    printf("FUXI_MODEM: ipa-dp %u s: txch c0 %#x c4 %#x c6 %#x | rxch c0 %#x c4 %#x c6 %#x | ev0 c0 %#x c4 %#x c6 %#x | ev1 c0 %#x c4 %#x c6 %#x\n",
           second, fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(tch)), fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(tch) + 0x10u),
           fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(tch) + 0x18u), fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(rch)),
           fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(rch) + 0x10u), fuxi_dp_rd(g, FUXI_GSI_CH_CNTXT_0(rch) + 0x18u),
           fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(FUXI_IPA_V55_TX_EV)), fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_TX_EV)),
           fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(FUXI_IPA_V55_TX_EV) + 0x18u), fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(FUXI_IPA_V55_RX_EV)),
           fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_4(FUXI_IPA_V55_RX_EV)), fuxi_dp_rd(g, FUXI_GSI_EV_CNTXT_0(FUXI_IPA_V55_RX_EV) + 0x18u));
    struct fuxi_gsi_event *te = &fuxi_ipa_dp.tx_ev[0], *re = &fuxi_ipa_dp.rx_ev[fuxi_ipa_dp.rx_ev_cons & (FUXI_IPA_RING_COUNT - 1u)];
    fuxi_dp_dcache_clean(te, sizeof *te); fuxi_dp_dcache_clean(re, sizeof *re);
    printf("FUXI_MODEM: ipa-dp %u s: tx_ev[0] ptr %#llx len %u code %u type %u ch %u | rx_ev[cons] ptr %#llx len %u code %u type %u ch %u\n",
           second, (unsigned long long)te->xfer_ptr, te->len, te->code, te->type, te->chid,
           (unsigned long long)re->xfer_ptr, re->len, re->code, re->type, re->chid);
}

#endif /* FUXI_IPA_DATA_H */
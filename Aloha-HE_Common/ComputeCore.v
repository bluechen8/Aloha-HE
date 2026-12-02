`timescale 1ns / 1ps
`include "CommonDefinitions.vh"


module ComputeCore #(
    parameter SRAM_REUSE = 0, // enabled only by the integrated secret-key walker
    // 1 = command_in comes from a register that holds it for the whole pass
    // (the integrated walker), so the core's own command register is bypassed.
    parameter EXT_COMMAND = 0,
//////////////////////////// Config Start //////////////////////////////////
  // Set this to 1 for generating FFT twiddle factors on the fly
  // Set this to 0 for using stored FFT twiddle factors
  parameter FFT_ON_THE_FLY_GENERATION = 0,

  // Set this to 1 to instantiate read and write logic for each BRAM.
  // This is used for testing purposes. All tests for intermediate results
  // needs this to be set to 1.
  parameter PROVIDE_DEBUG_IO = 0,

  // Ring dimension. N/LOGN are parameters (default 8192/13) so the composed
  // core can be elaborated at small N for verification. The arithmetic is
  // N-generic; only loop terminals / address slices scale with LOGN.
  parameter LOGN = 13,
  parameter N    = 1 << LOGN,

  // Encryption scheme select (Rung 6c): 0 = public-key (vendor PWM, the
  // SEAL-golden validation reference); 1 = secret-key (PWMSk, the product
  // datapath -- single multiply lane + negate-b + c1=a passthrough).
  parameter SCHEME = 0,

  // Sampler seed source: 0 = dina_ext (64-bit, zero-extended, as in the
  // standalone/co-simulation flows); 1 = the 160-bit prng_seed sideband.
  parameter SEED_SIDEBAND = 0
//////////////////////////// Config End ////////////////////////////////////
) (clk, rst,
          reseed_en, prng_rst_i,                               // C'-2 free-run PRNG controls (see below)
          prng_seed,                                           // 160-bit sampler seed (SEED_SIDEBAND=1)
          address_ext, bram_sel, dina_ext, doutb_ext, wea_ext, // send64() and receive64() testing interface to software
					command_in, command_we,                              // current instruction to execute
					done_ins_computation,                                // instruction computation finished
					grant_ext_io,                                        // grant BRAM access to send64/receive64 or to DMA
          dma_bram_byte_wea, dma_bram_abs_addr, dina_dma, doutb_dma, dma_bram_en, // DMA interface
          k_kg, k_kw, k_scale, k_gad, k_perm_h, ratio_mul, ratio_shift, m_aloha_mem                              // C'-3: storage banks lifted to top (SyncReadMem)
					);


//////////////////////// Constants in our design ///////////////////////////
localparam BRAM_RD_LAT = 2;

localparam FLP_WORDSIZE = `OVERALL_BITS;

localparam LOGQ = 54; // max bit-width of moduli
localparam W = 24;    // word size
localparam M = 17;    // bit-width of q_m


//////////////////// BRAM IDs: They must match with software ///////////////
// BRAM names according to paper are in comments
localparam FFT_BRAM_ID        = 3'd0; // "Complex BRAM"
localparam NTT_MSG_BRAM_ID    = 3'd1; // "Modular Ring BRAM 0"
localparam NTT_E1_BRAM_ID     = 3'd2; // "Modular Ring BRAM 1"
localparam NTT_V_BRAM_ID      = 3'd3; // "Modular Ring BRAM 2"
localparam ERROR_BRAM_ID      = 3'd4; // "Error Poly BRAM"
localparam NTT_KEY_BRAM_ID    = 3'd5; // "Modular Ring BRAM 3"
localparam FFT_BRAM_EXPAND_ID = 3'd6; // Complex BRAM with expand when writing to it
localparam FFT_IM_BRAM_ID     = 3'd7; // "Imag BRAM" (imaginary parts of complex BRAM)

// BRAM IDs for DMA:
localparam DMA_MSG_BRAM_ID = 2'd0;
localparam DMA_KEY_BRAM_ID = 2'd1;
localparam DMA_V_BRAM_ID   = 2'd2;
localparam DMA_FFT_BRAM_ID = 2'd3;



input clk, rst;
// One-limb resident key K (SRAM_REUSE only; tie to 0 otherwise). K.sample
// [63:56] holds the ternary secret in coefficient order, K.low [53:0] one key
// limb. k_kg runs the pass in KEYGEN mode: RNS reads zeros for its float input
// and the sample pass writes the ternary secret to K.sample.
// k_kw lets the RNS v lane, the NTT third lane and the CenterLift K lane write
// K.low. k_scale is R mod q of the pass's limb, the unit of the ternary map.
input k_kg, k_kw;
input [53:0] k_scale;
// Evaluation keys (SRAM_REUSE only; tie to 0 otherwise; docs/fhe/21): k_gad
// is the plain gadget P mod q_j that a scalar PWM pass multiplies the key limb
// by; k_perm_h is the Galois element h of a permuted PWM pass. Both hold for
// the whole command.
input [53:0] k_gad;
input [LOGN:0] k_perm_h;
// REFRESH output ratio for CenterLift's snapshot pass: 2^20 + M and
// min(20 - e, 67). Held for the command (fhe_top FHE_REFRESH_RATIO).
input [20:0] ratio_mul;
input [6:0]  ratio_shift;
// C'-2 free-run PRNG controls (default-tie for legacy: reseed_en=1, prng_rst_i=rst):
//   reseed_en  - 1 => this sampling pass reloads the Trivium from `seed` (the
//                per-pass-reload default, keystream restarts at word0). 0 => the
//                Trivium free-runs (no reload), so the keystream CONTINUES across
//                passes -> fresh a/e0 that never repeat. Driven per-pass by the walker.
//   prng_rst_i - power-on/zeroize reset for the sampler Trivium ONLY, DECOUPLED from
//                the per-EXE core `rst`. The walker pulses `rst` at every EXE; tying
//                the Trivium reset to that would wipe its state before every pass and
//                make free-run impossible, so the Trivium reset is a separate input.
input reseed_en, prng_rst_i;
input [159:0] prng_seed; // Trivium key [79:0], IV [159:80]
input [LOGN:0] address_ext; // SW-facing address: LOGN+1 bits spans the 2N coefficient space
input [2:0] bram_sel;
input [63:0] dina_ext;
input wea_ext;

input [39:0] command_in;
input command_we, grant_ext_io;
output [63:0] doutb_ext;
output done_ins_computation; // This becomes 1 when the instruction has finished. 

input [7:0] dma_bram_byte_wea;
input [17:0] dma_bram_abs_addr;
input [63:0] dina_dma;
output [63:0] doutb_dma;
input dma_bram_en;

// C'-3 SRAM-macro routing: the storage banks that used to be instantiated in
// this module are lifted out to the caliptra_top / CaliptraCoreBlackbox
// boundary (real SRAM on the Chisel side). This module now only drives the
// bank REQUESTS and reads the bank data back through the interface; the
// request-select muxes below are unchanged.
fhe_aloha_mem_if.req m_aloha_mem;

// DMA signals:
wire wea_dma;
assign wea_dma = (dma_bram_byte_wea == 8'hff) && dma_bram_en;
wire [1:0] dma_bram_sel;
assign dma_bram_sel = dma_bram_abs_addr[17:16];
wire [LOGN-1:0] dma_rdwr_addr;
assign dma_rdwr_addr = dma_bram_abs_addr[15:3];
wire grant_ext;
assign grant_ext = PROVIDE_DEBUG_IO ? grant_ext_io : 1'd0;


// command register (EXT_COMMAND: the caller holds the command for the pass):
wire [39:0] command;
wire [2:0] opcode;
wire [9:0] OP1, OP2, OP3;
wire [6:0] OP4;

generate if (EXT_COMMAND) begin : ext_command
  assign command = command_in;
end else begin : command_register
  reg [39:0] command_reg;
  always @(posedge clk) begin
    if(rst)
      command_reg <= 40'd0;
    else if(command_we)
      command_reg <= command_in;
  end
  assign command = command_reg;
end endgenerate

// reset signals and instruction decoding:
assign {OP4, OP3, OP2, OP1, opcode} = command;

wire transform_rst, transformation_done;
wire rns_rst, rns_done;
wire i2f_rst, i2f_done;
wire pwm_rst, pwm_done;
wire prj_rst, prj_done;
// Opcodes 6/7 are integer-only refresh support, enabled with shared storage.
wire sample_only = SRAM_REUSE && opcode == 3'd6;
wire lift_active = SRAM_REUSE && opcode == 3'd7;
wire lift_snapshot = lift_active && OP1[0];
wire lift_zero_src = lift_active && OP1[1];   // LIFT a zero message (evaluation keys)
wire lift_done, lift_we;
wire [LOGN-1:0] lift_rd_addr, lift_wr_addr;
wire [53:0] lift_data, lift_k_data;
wire [53:0] lift_q;
assign prj_rst       = opcode==3'd5 ? 1'b0 : 1'b1;
assign pwm_rst       = opcode==3'd4 ? 1'b0 : 1'b1;
assign i2f_rst       = opcode==3'd3 ? 1'b0 : 1'b1;
assign rns_rst       = opcode==3'd2 ? 1'b0 : 1'b1;
assign transform_rst = opcode==3'd1 ? 1'b0 : 1'b1;
// transform parameters general:
wire do_fft, is_dif;
assign is_dif = OP1[0];
assign do_fft = OP1[1];

// PWM negate-b flag (Rung 6c, sk-scheme only). Reuses OP1[0]; only consumed
// when opcode==PWM (so it never collides with is_dif, which the transform
// opcode owns). Setting it during PWM leaves random_sampling_rst asserted
// (do_fft=0,is_dif=1 -> sampler held in reset), so no spurious sampling.
wire pwm_negate;
assign pwm_negate = OP1[0];
// PWM encrypt flag (Rung 6c, sk-scheme only): 1 -> b operand from FFT_IM (the
// freshly-sampled uniform a); 0 -> from NTT_KEY (loaded c1). Reuses OP1[1]
// (do_fft, transform-only). With opcode==PWM, transform_rst=1 so the sampler
// stays in reset regardless of this bit.
wire pwm_enc;
assign pwm_enc = OP1[1];
// PWM evaluation-key modes (SRAM_REUSE): OP1[6] multiplies by the scalar
// k_gad, OP1[7] squares the key on BF1 first, OP1[8] reads the key at
// pi_h(k). OP1[9:6] is constants_sel (the NTT profile, up to 16), which only
// transforms decode.
wire pwm_gad, pwm_square, pwm_perm;
assign pwm_gad    = SRAM_REUSE && OP1[6];
assign pwm_square = SRAM_REUSE && OP1[7];
assign pwm_perm   = SRAM_REUSE && OP1[8];
// transform parameters ntt & i2f:
wire [3:0] current_k;
wire [M-1:0] qm;
wire [3:0] constants_sel;
assign current_k = OP1[5:2];
assign constants_sel = OP1[9:6];
assign qm = {OP3[6:0], OP2};
assign lift_q = {(13'h1fff >> (8-current_k)), qm, 23'b0, 1'b1};

// rns parameters:
wire [3:0] modulus_select;
assign modulus_select = constants_sel;  // the same OP1[9:6] limb select
wire [`EXPONENT_BITS:0] scale;
assign scale = {OP4, OP1[1:0], OP3[9:7]};
// i2f parameter:
wire [`EXPONENT_BITS:0] scale_i2f;
assign scale_i2f = {{3{scale[8]}}, scale[8:0]};
// random sampling signals:
wire random_sampling_rst;
wire random_sampling_done;
wire [159:0] random_sampling_seed;
wire sample_errors; // true: sample e0, e1, v; false: sample pk1
// Encrypt retains its transform-coupled sampling schedule. With shared storage,
// refresh and keygen use sample-only opcode 6 to sample without starting FFT;
// keygen's RNS then reads zeros in place of the FFT output (see rns below).
assign random_sampling_rst = sample_only ? 1'b0 : (do_fft && is_dif) || (~do_fft && ~is_dif) ? transform_rst : 1'd1;
assign random_sampling_seed = SEED_SIDEBAND ? prng_seed : {96'd0, dina_ext};
assign sample_errors = do_fft || sample_only;

assign done_ins_computation = transformation_done | rns_done | i2f_done | pwm_done | prj_done | (sample_only && random_sampling_done) | (lift_active && lift_done);

/******************** HW-SW interfaces ***************/

// Interface to Software for send64 and receive64 functions
// This is for testing only and will not be used when PROVIDE_DEBUG_IO == 0
wire [LOGN:0] ext_rdwr_addr;
assign ext_rdwr_addr = address_ext;

wire fft_ext_wea;
assign fft_ext_wea = wea_ext && ext_rdwr_addr[0] == 1 && (bram_sel == FFT_BRAM_ID || bram_sel == FFT_BRAM_EXPAND_ID);
wire do_expand;
assign do_expand = bram_sel == FFT_BRAM_EXPAND_ID;
wire fft_im_ext_wea;
assign fft_im_ext_wea = wea_ext && (bram_sel == FFT_IM_BRAM_ID || (SRAM_REUSE && bram_sel == NTT_KEY_BRAM_ID));

wire ntt_m_ext_wea_bank0, ntt_m_ext_wea_bank1;
assign ntt_m_ext_wea_bank0 = wea_ext && ext_rdwr_addr[0] == 0 && bram_sel == NTT_MSG_BRAM_ID;
assign ntt_m_ext_wea_bank1 = wea_ext && ext_rdwr_addr[0] == 1 && bram_sel == NTT_MSG_BRAM_ID;

wire ntt_v_ext_wea_bank0, ntt_v_ext_wea_bank1;
assign ntt_v_ext_wea_bank0 = wea_ext && ext_rdwr_addr[0] == 0 && bram_sel == NTT_V_BRAM_ID;
assign ntt_v_ext_wea_bank1 = wea_ext && ext_rdwr_addr[0] == 1 && bram_sel == NTT_V_BRAM_ID;

wire ntt_e1_ext_wea_bank0, ntt_e1_ext_wea_bank1;
assign ntt_e1_ext_wea_bank0 = wea_ext && ext_rdwr_addr[0] == 0 && bram_sel == NTT_E1_BRAM_ID;
assign ntt_e1_ext_wea_bank1 = wea_ext && ext_rdwr_addr[0] == 1 && bram_sel == NTT_E1_BRAM_ID;

wire ntt_key_ext_wea_bank0, ntt_key_ext_wea_bank1;
assign ntt_key_ext_wea_bank0 = wea_ext && ext_rdwr_addr[0] == 0 && bram_sel == NTT_KEY_BRAM_ID;
assign ntt_key_ext_wea_bank1 = wea_ext && ext_rdwr_addr[0] == 1 && bram_sel == NTT_KEY_BRAM_ID;

reg [FLP_WORDSIZE-1:0] real_part;
always @(posedge clk) begin
  if(wea_ext && ext_rdwr_addr[0] == 0)
    real_part <= dina_ext;
end

// Interface to DMA:
wire fft_dma_wea;
assign fft_dma_wea = wea_dma && dma_rdwr_addr[0] == 1 && dma_bram_sel == DMA_FFT_BRAM_ID;

wire ntt_m_dma_wea_bank0, ntt_m_dma_wea_bank1;
assign ntt_m_dma_wea_bank0 = wea_dma && dma_rdwr_addr[0] == 0 && dma_bram_sel == DMA_MSG_BRAM_ID;
assign ntt_m_dma_wea_bank1 = wea_dma && dma_rdwr_addr[0] == 1 && dma_bram_sel == DMA_MSG_BRAM_ID;

wire ntt_key_dma_wea_bank0, ntt_key_dma_wea_bank1;
assign ntt_key_dma_wea_bank0 = wea_dma && dma_rdwr_addr[0] == 0 && dma_bram_sel == DMA_KEY_BRAM_ID;
assign ntt_key_dma_wea_bank1 = wea_dma && dma_rdwr_addr[0] == 1 && dma_bram_sel == DMA_KEY_BRAM_ID;

wire ntt_v_dma_wea_bank0, ntt_v_ext_dma_bank1;
assign ntt_v_dma_wea_bank0 = wea_dma && dma_rdwr_addr[0] == 0 && dma_bram_sel == DMA_V_BRAM_ID;
assign ntt_v_dma_wea_bank1 = wea_dma && dma_rdwr_addr[0] == 1 && dma_bram_sel == DMA_V_BRAM_ID;

reg [FLP_WORDSIZE-1:0] real_part_dma;
always @(posedge clk) begin
  if(wea_dma && dma_rdwr_addr[0] == 0)
    real_part_dma <= dina_dma;
end


/******************** BRAMs and Local Data Bus ***************/


// FFT BRAMs: "Complex BRAM" and "Imag BRAM"
wire [LOGN-2:0] fft_write_addr_bank0, fft_write_addr_bank1;
wire [LOGN-2:0] ext_write_addr_bank0, ext_write_addr_bank1;
wire [LOGN-2:0] i2f_write_addr_bank0, i2f_write_addr_bank1;
wire [LOGN-2:0] fft_read_addr_bank0, fft_read_addr_bank1;
wire [2*FLP_WORDSIZE-1:0] fft_wr_data_bank0, fft_wr_data_bank1;
wire [2*FLP_WORDSIZE-1:0] ext_wr_data_bank0, ext_wr_data_bank1;
wire [2*FLP_WORDSIZE-1:0] i2f_wr_data_bank0, i2f_wr_data_bank1;
wire [2*FLP_WORDSIZE-1:0] fft_rd_data_bank0, fft_rd_data_bank1;
wire fft_wea_bank0, fft_wea_bank1;
wire i2f_wea_bank0, i2f_wea_bank1;
wire fft_ext_wea_bank0, fft_ext_wea_bank1;

wire [LOGN-1:0] pwm_b_rd_addr;
wire [LOGN-1:0] rns_read_addr;
wire [FLP_WORDSIZE-1:0] rns_read_data;
wire [LOGQ-1:0] fft_im_rd_data;
CenterLift #(.LOGN(LOGN), .BRAM_RD_LAT(BRAM_RD_LAT)) center_lift (
    .clk(clk), .rst(!lift_active), .snapshot(lift_snapshot), .zero_src(lift_zero_src), .target_q(lift_q),
    .rd_addr(lift_rd_addr), .wr_addr(lift_wr_addr),
    .msg0(m_aloha_mem.ntt_msg0_doutb), .msg1(m_aloha_mem.ntt_msg1_doutb),
    .saved(rns_read_data), .wr_data(lift_data), .wr_en(lift_we), .done(lift_done),
    .k0(m_aloha_mem.ntt_v0_doutb), .k1(m_aloha_mem.ntt_v1_doutb), .k_scale(k_scale), .k_data(lift_k_data),
    .ratio_mul(ratio_mul), .ratio_shift(ratio_shift)
);


wire [LOGN-2:0] prj_write_addr, prj_read_addr;
wire [2*FLP_WORDSIZE-1:0] prj_wr_data;
wire prj_wea_bank0, prj_wea_bank1;

wire [LOGN-1:0] fft_im_wr_addr;
wire [LOGQ-1:0] fft_im_wr_data;
wire fft_im_wea;
SharedFFTBrams #(
    .LOGN(LOGN),
    .LOGQ(LOGQ),
    .FLP_WORDSIZE(FLP_WORDSIZE),
    .BRAM_RD_LAT(BRAM_RD_LAT)
  ) fft_bram (
    .clk(clk),
    .is_fft((lift_active && !lift_snapshot) || ~pwm_rst || ~rns_rst || (~transform_rst & ~do_fft) || (bram_sel == FFT_IM_BRAM_ID || (SRAM_REUSE && bram_sel == NTT_KEY_BRAM_ID)) ? 1'd0 : 1'd1),

    // FFT Bank 0: (Complex BRAM)
    .fft_rd_addr_bank0((~transform_rst) ? fft_read_addr_bank0  : (~prj_rst) ? prj_read_addr  : (grant_ext ? ext_rdwr_addr[LOGN:2]  : {1'd1, dma_rdwr_addr[LOGN-1:2]})),
    .fft_wr_addr_bank0(lift_snapshot ? lift_wr_addr[LOGN-1:1] : (~transform_rst) ? fft_write_addr_bank0 : (~prj_rst) ? prj_write_addr : (~i2f_rst) ? i2f_write_addr_bank0 : ext_write_addr_bank0),
    .fft_rd_data_bank0(fft_rd_data_bank0), 
    .fft_wr_data_bank0(lift_snapshot ? {10'b0,lift_data,64'b0} : (~transform_rst) ? fft_wr_data_bank0    : (~prj_rst) ? prj_wr_data    : (~i2f_rst) ? i2f_wr_data_bank0    : ext_wr_data_bank0),
    .fft_wea_bank0(lift_snapshot ? (lift_we && lift_wr_addr[0] == 1'b0) :     (~transform_rst) ? fft_wea_bank0        : (~prj_rst) ? prj_wea_bank0  : (~i2f_rst) ? i2f_wea_bank0        : fft_ext_wea_bank0),
    
    // FFT Bank 1: (Complex BRAM)
    .fft_rd_addr_bank1((~transform_rst) ? fft_read_addr_bank1  : (~prj_rst) ? prj_read_addr  : (grant_ext ? ext_rdwr_addr[LOGN:2]  : {1'd1, dma_rdwr_addr[LOGN-1:2]})), 
    .fft_wr_addr_bank1(lift_snapshot ? lift_wr_addr[LOGN-1:1] : (~transform_rst) ? fft_write_addr_bank1 : (~prj_rst) ? prj_write_addr : (~i2f_rst) ? i2f_write_addr_bank1 : ext_write_addr_bank1),
    .fft_rd_data_bank1(fft_rd_data_bank1), 
    .fft_wr_data_bank1(lift_snapshot ? {10'b0,lift_data,64'b0} : (~transform_rst) ? fft_wr_data_bank1    : (~prj_rst) ? prj_wr_data    : (~i2f_rst) ? i2f_wr_data_bank1    : ext_wr_data_bank1),
    .fft_wea_bank1(lift_snapshot ? (lift_we && lift_wr_addr[0] == 1'b1) :     (~transform_rst) ? fft_wea_bank1        : (~prj_rst) ? prj_wea_bank1  : (~i2f_rst) ? i2f_wea_bank1        : fft_ext_wea_bank1),

    // RNS port: (Complex BRAM)
    .rns_rd_addr(lift_active ? lift_rd_addr : rns_read_addr),
    .rns_rd_data(rns_read_data), 
    
    // Key port: (Imag BRAM)
    .key_rd_addr((~pwm_rst             || !PROVIDE_DEBUG_IO) ? pwm_b_rd_addr  : ext_rdwr_addr[LOGN-1:0]), 
    .key_wr_addr((~random_sampling_rst || !PROVIDE_DEBUG_IO) ? fft_im_wr_addr : ext_rdwr_addr[LOGN-1:0]),
    .key_rd_data(fft_im_rd_data), 
    .key_wr_data((~random_sampling_rst || !PROVIDE_DEBUG_IO) ? fft_im_wr_data : dina_ext[LOGQ-1:0]),
    .key_wea(    (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? fft_im_wea     : fft_im_ext_wea)
`ifdef FHE_WALKER
    , .m_fft_mem(m_aloha_mem)  // C'-3: 4 FFT working banks lifted to Chisel SyncReadMem
`endif
  );

// Expand and Project modules operating on FFT BRAM (Complex BRAM)
Expand #(.LOGN(LOGN)) expand (
    .clk(clk), 
    .rst(rst),
    .do_expand(grant_ext ? do_expand : 1'd1),
    
    .addr_from_sw(grant_ext ? ext_rdwr_addr[LOGN:1]   : {1'd0, dma_rdwr_addr[LOGN-1:1]}),
    .data_from_sw(grant_ext ? {real_part, dina_ext} : {real_part_dma, dina_dma}),
    .wea_from_sw( grant_ext ? fft_ext_wea : fft_dma_wea),

    .wr_addr_bank0(ext_write_addr_bank0),
    .wr_data_bank0(ext_wr_data_bank0),
    .wea_bank0(fft_ext_wea_bank0),
    .wr_addr_bank1(ext_write_addr_bank1),
    .wr_data_bank1(ext_wr_data_bank1),
    .wea_bank1(fft_ext_wea_bank1)
  );

Project #(
    .LOGN(LOGN),
    .FLP_WORDSIZE(FLP_WORDSIZE),
    .BRAM_RD_LAT(BRAM_RD_LAT)
  ) project (
    .clk(clk),
    .rst(prj_rst),

    .fft_rd_addr(prj_read_addr),
    .fft_wr_addr(prj_write_addr),
    .fft_bank0_wea(prj_wea_bank0),
    .fft_bank1_wea(prj_wea_bank1),
    .fft_bank0_rd_data(fft_rd_data_bank0),
    .fft_bank1_rd_data(fft_rd_data_bank1),
    .fft_wr_data(prj_wr_data),

    .done(prj_done)
  );

// Reused physical memory ports: M has masked sample bytes; ntt_v ports back K.
wire msg0_wea, msg1_wea;
wire [LOGN-2:0] msg0_addra,msg0_addrb,msg1_addra,msg1_addrb;
wire [53:0] msg0_dina,msg1_dina;

// NTT BRAMs Message (Modular Ring BRAM 0):
wire [LOGN-2:0] ntt_m_write_addr_bank0, ntt_m_write_addr_bank1;
wire [LOGN-2:0] ntt_m_read_addr_bank0, ntt_m_read_addr_bank1;
wire [LOGN-2:0] rns_m_write_addr_bank0, rns_m_write_addr_bank1;
wire [LOGN-2:0] pwm_m_read_addr_bank0, pwm_m_read_addr_bank1;
wire [LOGN-2:0] pwm_m_write_addr_bank0, pwm_m_write_addr_bank1;
wire [LOGN-2:0] i2f_m_read_addr_bank0, i2f_m_read_addr_bank1;
wire [LOGQ-1:0] ntt_m_wr_data_bank0, ntt_m_wr_data_bank1;
wire [LOGQ-1:0] rns_m_wr_data_bank0, rns_m_wr_data_bank1;
wire [LOGQ-1:0] ntt_m_rd_data_bank0, ntt_m_rd_data_bank1;
wire [LOGQ-1:0] pwm_m_wr_data_bank0, pwm_m_wr_data_bank1;
wire pwm_m_wea_bank0, pwm_m_wea_bank1;
wire ntt_m_wea_bank0, ntt_m_wea_bank1;
wire rns_m_wea_bank0, rns_m_wea_bank1;
// C'-3: ntt_msg banks lifted to top (was NTTPolyBank ntt_msg_bank0/1).
assign msg0_addra = lift_active ? lift_wr_addr[LOGN-1:1] : ~transform_rst ? ntt_m_write_addr_bank0 : (~rns_rst ? rns_m_write_addr_bank0 : (~pwm_rst ? pwm_m_write_addr_bank0 : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1])));
assign msg0_addrb = lift_active ? lift_rd_addr[LOGN-1:1] : ~transform_rst ? ntt_m_read_addr_bank0  : (~pwm_rst ? pwm_m_read_addr_bank0  : (~i2f_rst ? i2f_m_read_addr_bank0  : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1])));
assign msg0_dina = lift_active ? lift_data : ~transform_rst ? ntt_m_wr_data_bank0    : (~rns_rst ? rns_m_wr_data_bank0    : (~pwm_rst ? pwm_m_wr_data_bank0    : (grant_ext ? dina_ext[LOGQ-1:0]  : dina_dma[LOGQ-1:0])));
assign msg0_wea = lift_active ? (!lift_snapshot && lift_we && lift_wr_addr[0] == 1'b0) : ~transform_rst ? ntt_m_wea_bank0        : (~rns_rst ? rns_m_wea_bank0        : (~pwm_rst ? pwm_m_wea_bank0        : (grant_ext ? ntt_m_ext_wea_bank0 : ntt_m_dma_wea_bank0)));
assign ntt_m_rd_data_bank0 = m_aloha_mem.ntt_msg0_doutb[53:0];
assign msg1_addra = lift_active ? lift_wr_addr[LOGN-1:1] : ~transform_rst ? ntt_m_write_addr_bank1 : (~rns_rst ? rns_m_write_addr_bank1 : (~pwm_rst ? pwm_m_write_addr_bank1 : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1])));
assign msg1_addrb = lift_active ? lift_rd_addr[LOGN-1:1] : ~transform_rst ? ntt_m_read_addr_bank1  : (~pwm_rst ? pwm_m_read_addr_bank1  : (~i2f_rst ? i2f_m_read_addr_bank1  : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1])));
assign msg1_dina = lift_active ? lift_data : ~transform_rst ? ntt_m_wr_data_bank1    : (~rns_rst ? rns_m_wr_data_bank1    : (~pwm_rst ? pwm_m_wr_data_bank1    : (grant_ext ? dina_ext[LOGQ-1:0]  : dina_dma[LOGQ-1:0])));
assign msg1_wea = lift_active ? (!lift_snapshot && lift_we && lift_wr_addr[0] == 1'b1) : ~transform_rst ? ntt_m_wea_bank1        : (~rns_rst ? rns_m_wea_bank1        : (~pwm_rst ? pwm_m_wea_bank1        : (grant_ext ? ntt_m_ext_wea_bank1 : ntt_m_dma_wea_bank1)));
assign ntt_m_rd_data_bank1 = m_aloha_mem.ntt_msg1_doutb[53:0];


wire [LOGN-1:0] pwm_result_wr_addr;
wire pwm_r_wea;
wire [LOGQ-1:0] pwm_c0_wr_data, pwm_c1_wr_data;
// NTT BRAMs v (Modular Ring BRAM 2):
wire [LOGN-2:0] ntt_v_write_addr_bank0, ntt_v_write_addr_bank1;
wire [LOGN-2:0] ntt_v_read_addr_bank0, ntt_v_read_addr_bank1;
wire [LOGN-2:0] pwm_v_read_addr_bank0, pwm_v_read_addr_bank1;
wire [LOGN-2:0] rns_v_write_addr_bank0, rns_v_write_addr_bank1;
wire [LOGQ-1:0] ntt_v_wr_data_bank0, ntt_v_wr_data_bank1;
wire [LOGQ-1:0] rns_v_wr_data_bank0, rns_v_wr_data_bank1;
wire [LOGQ-1:0] ntt_v_rd_data_bank0, ntt_v_rd_data_bank1;
wire ntt_v_wea_bank0, ntt_v_wea_bank1;
wire rns_v_wea_bank0, rns_v_wea_bank1;
wire [1:0] k_sample_read;   // K.sample at the v lane's read (SRAM_REUSE)


// NTT BRAMs e1 (Modular Ring BRAM 1):
wire [LOGN-2:0] ntt_e1_write_addr_bank0, ntt_e1_write_addr_bank1;
wire [LOGN-2:0] ntt_e1_read_addr_bank0, ntt_e1_read_addr_bank1;
wire [LOGN-2:0] pwm_e1_read_addr_bank0, pwm_e1_read_addr_bank1;
wire [LOGN-2:0] rns_e1_write_addr_bank0, rns_e1_write_addr_bank1;
wire [LOGQ-1:0] ntt_e1_wr_data_bank0, ntt_e1_wr_data_bank1;
wire [LOGQ-1:0] rns_e1_wr_data_bank0, rns_e1_wr_data_bank1;
wire [LOGQ-1:0] ntt_e1_rd_data_bank0, ntt_e1_rd_data_bank1;
wire ntt_e1_wea_bank0, ntt_e1_wea_bank1;
wire rns_e1_wea_bank0, rns_e1_wea_bank1;
// C'-3 NTT_E1 bank drop: the e1 poly is never produced or consumed on the
// secret-key datapath (PWMSk reads b1/c1 from FFT_IM/NTT_KEY, not NTT_E1;
// the UnifiedTransformation e1 lane still writes/reads these banks in parallel
// but its result feeds nothing in SCHEME==1). So the two NTT_E1 storage banks
// are instantiated ONLY for the pk reference path (SCHEME==0) and dropped for
// the sk product path (SCHEME==1), where ntt_e1_rd_data is tied to 0. This is a
// pure storage (SRAM-macro) win; the datapath is byte-unchanged.
generate
if (SCHEME == 0) begin : g_ntt_e1_bank
// C'-3: ntt_e1 banks lifted to top (pk reference path only).
assign m_aloha_mem.ntt_e1_0_addra = ~transform_rst ? ntt_e1_write_addr_bank0 : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_write_addr_bank0 : ext_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_e1_0_addrb = ~transform_rst ? ntt_e1_read_addr_bank0  : (~pwm_rst || !PROVIDE_DEBUG_IO ? pwm_e1_read_addr_bank0  : ext_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_e1_0_dina  = ~transform_rst ? ntt_e1_wr_data_bank0    : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_wr_data_bank0    : dina_ext[LOGQ-1:0]);
assign m_aloha_mem.ntt_e1_0_wea   = ~transform_rst ? ntt_e1_wea_bank0        : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_wea_bank0        : ntt_e1_ext_wea_bank0);
assign ntt_e1_rd_data_bank0 = m_aloha_mem.ntt_e1_0_doutb;
assign m_aloha_mem.ntt_e1_1_addra = ~transform_rst ? ntt_e1_write_addr_bank1 : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_write_addr_bank1 : ext_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_e1_1_addrb = ~transform_rst ? ntt_e1_read_addr_bank1  : (~pwm_rst || !PROVIDE_DEBUG_IO ? pwm_e1_read_addr_bank1  : ext_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_e1_1_dina  = ~transform_rst ? ntt_e1_wr_data_bank1    : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_wr_data_bank1    : dina_ext[LOGQ-1:0]);
assign m_aloha_mem.ntt_e1_1_wea   = ~transform_rst ? ntt_e1_wea_bank1        : (~rns_rst || !PROVIDE_DEBUG_IO ? rns_e1_wea_bank1        : ntt_e1_ext_wea_bank1);
assign ntt_e1_rd_data_bank1 = m_aloha_mem.ntt_e1_1_doutb;
end else begin : g_ntt_e1_drop
// C'-3: NTT_E1 dropped on the sk product path -- tie the lifted req off.
assign m_aloha_mem.ntt_e1_0_addra = '0;
assign m_aloha_mem.ntt_e1_0_addrb = '0;
assign m_aloha_mem.ntt_e1_0_dina  = '0;
assign m_aloha_mem.ntt_e1_0_wea   = 1'b0;
assign m_aloha_mem.ntt_e1_1_addra = '0;
assign m_aloha_mem.ntt_e1_1_addrb = '0;
assign m_aloha_mem.ntt_e1_1_dina  = '0;
assign m_aloha_mem.ntt_e1_1_wea   = 1'b0;
assign ntt_e1_rd_data_bank0 = '0;
assign ntt_e1_rd_data_bank1 = '0;
end
endgenerate


// NTT BRAMs key (Modular Ring BRAM 3):
wire [LOGN-2:0] pwm_key_read_addr_bank0, pwm_key_read_addr_bank1;
wire [LOGN-2:0] pwm_key_write_addr_bank0, pwm_key_write_addr_bank1;
wire [LOGQ-1:0] ntt_key_rd_data_bank0, ntt_key_rd_data_bank1;
wire [LOGQ-1:0] pwm_key_wr_data_bank0, pwm_key_wr_data_bank1;
wire pwm_key_wea_bank0, pwm_key_wea_bank1;
// C'-3: ntt_key banks lifted to top (was NTTPolyBank ntt_key_bank0/1).
assign m_aloha_mem.ntt_key0_addra = ~pwm_rst ? pwm_key_write_addr_bank0 : (grant_ext ? ext_rdwr_addr[LOGN-1:1]   : dma_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_key0_addrb = ~pwm_rst ? pwm_key_read_addr_bank0  : (grant_ext ? ext_rdwr_addr[LOGN-1:1]   : dma_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_key0_dina  = ~pwm_rst ? pwm_key_wr_data_bank0    : (grant_ext ? dina_ext[LOGQ-1:0]    : dina_dma[LOGQ-1:0]);
assign m_aloha_mem.ntt_key0_wea   = ~pwm_rst ? pwm_key_wea_bank0        : (grant_ext ? ntt_key_ext_wea_bank0 : ntt_key_dma_wea_bank0);
assign ntt_key_rd_data_bank0 = SRAM_REUSE ? m_aloha_mem.fft_lower0_doutb[53:0] : m_aloha_mem.ntt_key0_doutb;
assign m_aloha_mem.ntt_key1_addra = ~pwm_rst ? pwm_key_write_addr_bank1 : (grant_ext ? ext_rdwr_addr[LOGN-1:1]   : dma_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_key1_addrb = ~pwm_rst ? pwm_key_read_addr_bank1  : (grant_ext ? ext_rdwr_addr[LOGN-1:1]   : dma_rdwr_addr[LOGN-1:1]);
assign m_aloha_mem.ntt_key1_dina  = ~pwm_rst ? pwm_key_wr_data_bank1    : (grant_ext ? dina_ext[LOGQ-1:0]    : dina_dma[LOGQ-1:0]);
assign m_aloha_mem.ntt_key1_wea   = ~pwm_rst ? pwm_key_wea_bank1        : (grant_ext ? ntt_key_ext_wea_bank1 : ntt_key_dma_wea_bank1);
assign ntt_key_rd_data_bank1 = SRAM_REUSE ? m_aloha_mem.fft_lower1_doutb[53:0] : m_aloha_mem.ntt_key1_doutb;


wire [7:0] sample_read_data;
// Random polynomial BRAMs (Error Poly BRAM):
wire e0_bram_wea,e1_bram_wea,v_bram_wea;
wire [LOGN-1:0] e0_bram_rd_addr,e1_bram_rd_addr,v_bram_rd_addr;
wire [LOGN-1:0] e0_bram_wr_addr,e1_bram_wr_addr,v_bram_wr_addr;
wire [5:0] e0_bram_wr_data,e1_bram_wr_data;
wire [1:0] v_bram_wr_data;
wire [5:0] e0_bram_rd_data,e1_bram_rd_data;
wire [1:0] v_bram_rd_data;
generate if (SRAM_REUSE) begin : one_limb_key
// K is the one-limb resident key, N/2 64-bit rows per parity. Each pass drives
// at most one K writer and one K reader:
//   SAMPLE (k_kg)  ternary s -> K.sample, mask 0x80;
//   RNS            v lane reads K.sample, writes s*k_scale mod q to K.low (k_kw);
//   NTT            third lane transforms K.low in place (k_kw);
//   LIFT           K lane reads K.sample, writes K.low (k_kw);
//   PWM            reads K.low as a.
// Every other writer touches K.low only (mask 0x7f).
wire k_sample_write = k_kg && sample_only && v_bram_wea;
wire [LOGN-2:0] k_sample_row = v_bram_wr_addr[LOGN-1:1];
wire [LOGN-2:0] k_lift_row = lift_wr_addr[LOGN-1:1];
wire [LOGN-2:0] k_v_rd_row = v_bram_rd_addr[LOGN-1:1];
wire [LOGN-2:0] k_lift_rd_row = lift_rd_addr[LOGN-1:1];
wire k_lift_we = k_kw && lift_active && !lift_snapshot && lift_we;
assign m_aloha_mem.ntt_v0_addra = k_sample_write ? k_sample_row : ~transform_rst ? ntt_v_write_addr_bank0 : ~rns_rst ? rns_v_write_addr_bank0 : k_lift_row;
assign m_aloha_mem.ntt_v0_addrb = ~transform_rst ? ntt_v_read_addr_bank0 : ~rns_rst ? k_v_rd_row : lift_active ? k_lift_rd_row : pwm_v_read_addr_bank0;
assign m_aloha_mem.ntt_v0_dina  = k_sample_write ? {6'd0, v_bram_wr_data, 56'd0} :
                                  {10'd0, ~transform_rst ? ntt_v_wr_data_bank0 : ~rns_rst ? rns_v_wr_data_bank0 : lift_k_data};
assign m_aloha_mem.ntt_v0_wea   = k_sample_write ? !v_bram_wr_addr[0] :
                                  ~transform_rst ? k_kw && ntt_v_wea_bank0 : ~rns_rst ? k_kw && rns_v_wea_bank0 :
                                  k_lift_we && !lift_wr_addr[0];
assign m_aloha_mem.ntt_v0_mask  = k_sample_write ? 8'h80 : 8'h7f;
assign m_aloha_mem.ntt_v1_addra = k_sample_write ? k_sample_row : ~transform_rst ? ntt_v_write_addr_bank1 : ~rns_rst ? rns_v_write_addr_bank1 : k_lift_row;
assign m_aloha_mem.ntt_v1_addrb = ~transform_rst ? ntt_v_read_addr_bank1 : ~rns_rst ? k_v_rd_row : lift_active ? k_lift_rd_row : pwm_v_read_addr_bank1;
assign m_aloha_mem.ntt_v1_dina  = k_sample_write ? {6'd0, v_bram_wr_data, 56'd0} :
                                  {10'd0, ~transform_rst ? ntt_v_wr_data_bank1 : ~rns_rst ? rns_v_wr_data_bank1 : lift_k_data};
assign m_aloha_mem.ntt_v1_wea   = k_sample_write ? v_bram_wr_addr[0] :
                                  ~transform_rst ? k_kw && ntt_v_wea_bank1 : ~rns_rst ? k_kw && rns_v_wea_bank1 :
                                  k_lift_we && lift_wr_addr[0];
assign m_aloha_mem.ntt_v1_mask  = k_sample_write ? 8'h80 : 8'h7f;
// The v lane reads K.sample in coefficient order: select the parity of the
// read issued BRAM_RD_LAT cycles ago, like the M sample byte.
wire k_sample_bank;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) k_sample_bank_delay
  (.clk(clk), .in(v_bram_rd_addr[0]), .out(k_sample_bank));
assign k_sample_read = k_sample_bank ? m_aloha_mem.ntt_v1_doutb[57:56] : m_aloha_mem.ntt_v0_doutb[57:56];
end else begin : reference_v
assign m_aloha_mem.ntt_v0_addra = ~transform_rst ? ntt_v_write_addr_bank0 : (~rns_rst ? rns_v_write_addr_bank0 : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1]));
assign m_aloha_mem.ntt_v0_addrb = ~transform_rst ? ntt_v_read_addr_bank0  : (~pwm_rst ? pwm_v_read_addr_bank0  : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1]));
assign m_aloha_mem.ntt_v0_dina  = {10'd0, ~transform_rst ? ntt_v_wr_data_bank0    : (~rns_rst ? rns_v_wr_data_bank0    : (grant_ext ? dina_ext[LOGQ-1:0]  : dina_dma[LOGQ-1:0]))};
assign m_aloha_mem.ntt_v0_wea   = ~transform_rst ? ntt_v_wea_bank0        : (~rns_rst ? rns_v_wea_bank0        : (grant_ext ? ntt_v_ext_wea_bank0 : ntt_v_dma_wea_bank0));
assign m_aloha_mem.ntt_v0_mask  = 8'h7f;
assign m_aloha_mem.ntt_v1_addra = ~transform_rst ? ntt_v_write_addr_bank1 : (~rns_rst ? rns_v_write_addr_bank1 : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1]));
assign m_aloha_mem.ntt_v1_addrb = ~transform_rst ? ntt_v_read_addr_bank1  : (~pwm_rst ? pwm_v_read_addr_bank1  : (grant_ext ? ext_rdwr_addr[LOGN-1:1] : dma_rdwr_addr[LOGN-1:1]));
assign m_aloha_mem.ntt_v1_dina  = {10'd0, ~transform_rst ? ntt_v_wr_data_bank1    : (~rns_rst ? rns_v_wr_data_bank1    : (grant_ext ? dina_ext[LOGQ-1:0]  : dina_dma[LOGQ-1:0]))};
assign m_aloha_mem.ntt_v1_wea   = ~transform_rst ? ntt_v_wea_bank1        : (~rns_rst ? rns_v_wea_bank1        : (grant_ext ? ntt_v_ext_wea_bank1 : ntt_v_dma_wea_bank1));
assign m_aloha_mem.ntt_v1_mask  = 8'h7f;
assign k_sample_read = 2'd0;
end endgenerate
assign ntt_v_rd_data_bank0 = m_aloha_mem.ntt_v0_doutb[53:0];
assign ntt_v_rd_data_bank1 = m_aloha_mem.ntt_v1_doutb[53:0];
// C'-3: e0/e1/v single-port banks lifted to top (was CBDPolyBRAM/TernaryPolyBRAM).
assign m_aloha_mem.e0_wea   = e0_bram_wea;
assign m_aloha_mem.e0_addra = ~random_sampling_rst ? e0_bram_wr_addr : (~rns_rst || !PROVIDE_DEBUG_IO ? e0_bram_rd_addr : ext_rdwr_addr[LOGN-1:0]);
assign m_aloha_mem.e0_dina  = e0_bram_wr_data;
assign e0_bram_rd_data = SRAM_REUSE ? sample_read_data[5:0] : m_aloha_mem.e0_douta;
// C'-3: e1 ERROR sampler bank dropped on the sk product path (SCHEME==1), just
// like NTT_E1. On the sk scheme c1=a is a plaintext passthrough with no second
// error e1 and no second multiply, so e1_bram is write-only-dead: RandomSampling
// still samples e1 but its only functional reader is the RNS e1-expansion, which
// lands solely in the (dropped) ntt_e1 banks; PWMSk never reads it. Kept for the
// pk reference path (SCHEME==0), where e1 is a real ciphertext component.
generate
if (SCHEME == 0) begin : g_e1_bram
assign m_aloha_mem.e1_wea   = e1_bram_wea;
assign m_aloha_mem.e1_addra = ~random_sampling_rst ? e1_bram_wr_addr : (~rns_rst || !PROVIDE_DEBUG_IO ? e1_bram_rd_addr : ext_rdwr_addr[LOGN-1:0]);
assign m_aloha_mem.e1_dina  = e1_bram_wr_data;
assign e1_bram_rd_data = m_aloha_mem.e1_douta;
end else begin : g_e1_bram_drop
assign m_aloha_mem.e1_wea   = 1'b0;
assign m_aloha_mem.e1_addra = '0;
assign m_aloha_mem.e1_dina  = '0;
assign e1_bram_rd_data = '0;
end
endgenerate
assign m_aloha_mem.vt_wea   = v_bram_wea;
assign m_aloha_mem.vt_addra = ~random_sampling_rst ? v_bram_wr_addr : (~rns_rst || !PROVIDE_DEBUG_IO ? v_bram_rd_addr : ext_rdwr_addr[LOGN-1:0]);
assign m_aloha_mem.vt_dina  = v_bram_wr_data;
assign v_bram_rd_data = m_aloha_mem.vt_douta;


// Constants ROM:
// contains the "Twiddle factor cache" for FFT and NTT twiddle factor generation and the RNS constants
wire [`FHE_CROM_AW-1:0] transform_tw_rom_addr;
wire [`FHE_CROM_AW-1:0] rns_constant_rom_addr;  // RNS constants sit in the 128-word prefix
wire [2*FLP_WORDSIZE-1:0] tw_rom_data;
// C'-3: constants ROM lifted to top (was FFTTw_RNS_ROM constants_rom).
assign m_aloha_mem.crom_addra = (~transform_rst) ? transform_tw_rom_addr : rns_constant_rom_addr;
assign tw_rom_data = m_aloha_mem.crom_douta;


/******************** Unified Transformation Module ***************/
// Unified Transformation module also contains the Shared Arithmetic Unit
// Transformation module must stay in reset a few cycles before starting computation:
reg transform_rst_1DP,transform_rst_2DP,transform_rst_3DP;
reg is_dif_UnifTrans_DP, is_fft_UnifTrans_DP;
always @(posedge clk) begin
  if(rst) begin
    transform_rst_1DP <= 1;
    transform_rst_2DP <= 1;
    transform_rst_3DP <= 1;
  end else begin
    transform_rst_1DP <= transform_rst;
    transform_rst_2DP <= transform_rst_1DP;
    transform_rst_3DP <= transform_rst_2DP;
  end

  // register for unified Transformation control signals (improves placability)
  is_dif_UnifTrans_DP <= is_dif;
  is_fft_UnifTrans_DP <= do_fft;
end

wire [LOGQ-1:0] pwm_bf0_ina, pwm_bf0_inb, pwm_bf0_tw, pwm_bf0_result, pwm_bf1_ina, pwm_bf1_inb, pwm_bf1_tw, pwm_bf1_result;
wire [107:0] rns_significant;
wire [23:0] rns_significant_low;
wire [LOGQ-1:0] rns_mult_factor, rns_mult_result;
UnifiedTransformation #(
    .FFT_ON_THE_FLY_GENERATION(FFT_ON_THE_FLY_GENERATION),
    .ADDR_WIDTH_ROM(`FHE_CROM_AW),
    .N(N)
  ) unified_transform (
    .clk(clk),
    .rst(transform_rst_3DP | transform_rst),
    .is_dif(is_dif_UnifTrans_DP),
    .is_fft(is_fft_UnifTrans_DP),

    // debug i/o: not used
    .base_address_debug(),
    .gap_debug(),
    .base_address_debug_out(),
    .gap_debug_out(),
    .stall_debug(),
    .stage_done_debug(),

    // modulus info for NTT
    .current_k(current_k),
    .qm(qm),
    .constants_sel(constants_sel),

    // fft bram bank 0:
    .data_to_bram_0_fft(fft_wr_data_bank0),
    .data_from_bram_0_fft(fft_rd_data_bank0),
    .read_addr_0_fft(fft_read_addr_bank0),
    .write_addr_0_fft(fft_write_addr_bank0),
    .wea_0_fft(fft_wea_bank0),

    // fft bram bank 1:
    .data_to_bram_1_fft(fft_wr_data_bank1),
    .data_from_bram_1_fft(fft_rd_data_bank1),
    .read_addr_1_fft(fft_read_addr_bank1),
    .write_addr_1_fft(fft_write_addr_bank1),
    .wea_1_fft(fft_wea_bank1),

    // ntt bram bank 0:
    .data_to_bram_0_ntt(ntt_m_wr_data_bank0),
    .data_from_bram_0_ntt(ntt_m_rd_data_bank0),
    .read_addr_0_ntt(ntt_m_read_addr_bank0),
    .write_addr_0_ntt(ntt_m_write_addr_bank0),
    .wea_0_ntt(ntt_m_wea_bank0),

    // ntt bram bank 1:
    .data_to_bram_1_ntt(ntt_m_wr_data_bank1),
    .data_from_bram_1_ntt(ntt_m_rd_data_bank1),
    .read_addr_1_ntt(ntt_m_read_addr_bank1),
    .write_addr_1_ntt(ntt_m_write_addr_bank1),
    .wea_1_ntt(ntt_m_wea_bank1),

    // ntt bram bank 2:
    .data_to_bram_2_ntt(ntt_e1_wr_data_bank0),
    .data_from_bram_2_ntt(ntt_e1_rd_data_bank0),
    .read_addr_2_ntt(ntt_e1_read_addr_bank0),
    .write_addr_2_ntt(ntt_e1_write_addr_bank0),
    .wea_2_ntt(ntt_e1_wea_bank0),

    // ntt bram bank 3:
    .data_to_bram_3_ntt(ntt_e1_wr_data_bank1),
    .data_from_bram_3_ntt(ntt_e1_rd_data_bank1),
    .read_addr_3_ntt(ntt_e1_read_addr_bank1),
    .write_addr_3_ntt(ntt_e1_write_addr_bank1),
    .wea_3_ntt(ntt_e1_wea_bank1),

    // ntt bram bank 4:
    .data_to_bram_4_ntt(ntt_v_wr_data_bank0),
    .data_from_bram_4_ntt(ntt_v_rd_data_bank0),
    .read_addr_4_ntt(ntt_v_read_addr_bank0),
    .write_addr_4_ntt(ntt_v_write_addr_bank0),
    .wea_4_ntt(ntt_v_wea_bank0),

    // ntt bram bank 5:
    .data_to_bram_5_ntt(ntt_v_wr_data_bank1),
    .data_from_bram_5_ntt(ntt_v_rd_data_bank1),
    .read_addr_5_ntt(ntt_v_read_addr_bank1),
    .write_addr_5_ntt(ntt_v_write_addr_bank1),
    .wea_5_ntt(ntt_v_wea_bank1),

    // twiddle factor rom:
    .tw_rom_addr(transform_tw_rom_addr),
    .tw_rom_data(tw_rom_data),

    // connection for PWM module (Shared Arithmetic Unit)
    .rst_pwm(pwm_rst),
    .pwm_bf0_ina(pwm_bf0_ina),
    .pwm_bf0_inb(pwm_bf0_inb),
    .pwm_bf0_tw(pwm_bf0_tw),
    .pwm_bf0_result(pwm_bf0_result),
    .pwm_bf2_ina(pwm_bf1_ina),
    .pwm_bf2_inb(pwm_bf1_inb),
    .pwm_bf2_tw(pwm_bf1_tw),
    .pwm_bf2_result(pwm_bf1_result),
    
    // connection to UnifiedTransformation to reuse reduction and multiplier (Shared Arithmetic Unit)
    .rns_significant(rns_significant),
    .rns_significant_low(rns_significant_low),
    .rns_mult_factor(rns_mult_factor),
    .rns_mult_result(rns_mult_result),

    // The integration has no stored FFT-twiddle table: it builds with
    // FFT_ON_THE_FLY_GENERATION=1, which never reads this port.
    .ftw_rom_addr(),
    .ftw_rom_data(128'd0),

    .done(transformation_done)
  );


/******************** RNS Unit ***************/
reg rns_rst_1DP,rns_rst_2DP,rns_rst_3DP;
always @(posedge clk) begin
  if(rst) begin
    rns_rst_1DP <= 1;
    rns_rst_2DP <= 1;
    rns_rst_3DP <= 1;
  end else begin
    rns_rst_1DP <= rns_rst;
    rns_rst_2DP <= rns_rst_1DP;
    rns_rst_3DP <= rns_rst_2DP;
  end
end

wire [LOGN-1:0] rns_write_addr;
wire [LOGQ-1:0] rns_write_data;
wire rns_wea;
assign rns_m_write_addr_bank0 = rns_write_addr[LOGN-1:1];
assign rns_m_write_addr_bank1 = rns_write_addr[LOGN-1:1];
assign rns_m_wr_data_bank0 = rns_write_data;
assign rns_m_wr_data_bank1 = rns_write_data;
assign rns_m_wea_bank0 = rns_wea & ~rns_write_addr[0];
assign rns_m_wea_bank1 = rns_wea &  rns_write_addr[0];
assign rns_constant_rom_addr[`FHE_CROM_AW-1:7] = 'd0;
wire [LOGN-1:0] rns_v_write_addr;
wire [LOGQ-1:0] rns_v_write_data;
wire rns_v_wea;
assign rns_v_write_addr_bank0 = rns_v_write_addr[LOGN-1:1];
assign rns_v_write_addr_bank1 = rns_v_write_addr[LOGN-1:1];
assign rns_v_wr_data_bank0 = rns_v_write_data;
assign rns_v_wr_data_bank1 = rns_v_write_data;
assign rns_v_wea_bank0 = rns_v_wea & ~rns_v_write_addr[0];
assign rns_v_wea_bank1 = rns_v_wea &  rns_v_write_addr[0];
wire [LOGN-1:0] rns_e1_write_addr;
wire [LOGQ-1:0] rns_e1_write_data;
wire rns_e1_wea;
assign rns_e1_write_addr_bank0 = rns_e1_write_addr[LOGN-1:1];
assign rns_e1_write_addr_bank1 = rns_e1_write_addr[LOGN-1:1];
assign rns_e1_wr_data_bank0 = rns_e1_write_data;
assign rns_e1_wr_data_bank1 = rns_e1_write_data;
assign rns_e1_wea_bank0 = rns_e1_wea & ~rns_e1_write_addr[0];
assign rns_e1_wea_bank1 = rns_e1_wea &  rns_e1_write_addr[0];
RNS #(
    .N(N),    // polynomial degree
    .LOGN(LOGN),   // bit-size of polynomial coeficient addressing 
    .LOGQ(LOGQ),   // maximum bit-size of one modulus
    .LOGI(4),    // 2*4 = 16 supported different moduli
    .W(W),      // word-size of WL-Montgomery reduction in bits
    .L(3),       // number of stages in WL-Montgomery reduction
    .M(M),      // number of non-zero bits in modulus
    .ROM_BASE_ADDR(LOGN+26) // base address with metadata (=39 @N=8192; scales with the RNS-const ROM cache stride)
  ) rns (
    .clk(clk),
    .rst(rns_rst_3DP | rns_rst),
    .modulus_select(modulus_select),
    .scale(scale),

    .current_k(current_k),
    .qm(qm),
    // {0, 1, q-1} unless the one-limb key folds R into the map
    .v_scale(SRAM_REUSE ? k_scale : {{(LOGQ-1){1'b0}}, 1'b1}),

    // fft bram: keygen has no message, so its RNS takes zeros (the old
    // FFT-over-zeros output) instead of whatever FFT_EXP holds.
    .bram_rd_addr(rns_read_addr),
    .bram_rd_data(SRAM_REUSE && k_kg ? {FLP_WORDSIZE{1'b0}} : rns_read_data),

    // message bram:
    .bram_wr_addr(rns_write_addr),
    .bram_wr_data(rns_write_data),
    .bram_wea(rns_wea),
    
    // error polynomials brams:
    .e0_bram_rd_addr(e0_bram_rd_addr),
    .e0_bram_rd_data(e0_bram_rd_data),
    .e1_bram_rd_addr(e1_bram_rd_addr),
    .e1_bram_rd_data(e1_bram_rd_data),
    .v_bram_rd_addr(v_bram_rd_addr),
    .v_bram_rd_data(SRAM_REUSE ? k_sample_read : v_bram_rd_data),

    .v_bram_wr_addr(rns_v_write_addr),
    .v_bram_wr_data(rns_v_write_data),
    .v_bram_wea(rns_v_wea),
    .e1_bram_wr_addr(rns_e1_write_addr),
    .e1_bram_wr_data(rns_e1_write_data),
    .e1_bram_wea(rns_e1_wea),

    // auxiliary rom:
    .rom_addr(rns_constant_rom_addr[6:0]),
    .rom_data(tw_rom_data),

    // connection to RNS module using NTT TwFctGen and NTT BF 1
    .significant(rns_significant),
    .significant_low(rns_significant_low),
    .mult_factor(rns_mult_factor),
    .mult_result(rns_mult_result),

    .done(rns_done)
  );

/******************** Point-wise Multiplication Unit ***************/
wire [LOGN-1:0] pwm_a_rd_addr;
assign pwm_v_read_addr_bank0 = pwm_a_rd_addr[LOGN-1:1];
assign pwm_v_read_addr_bank1 = pwm_a_rd_addr[LOGN-1:1]; 
wire pwm_a_bank_sel_delayed;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) pwm_a_bank_sel_delay (.clk(clk), .in(pwm_a_rd_addr[0]), .out(pwm_a_bank_sel_delayed));
assign pwm_key_read_addr_bank0 = pwm_b_rd_addr[LOGN-1:1];
assign pwm_key_read_addr_bank1 = pwm_b_rd_addr[LOGN-1:1]; 
wire pwm_b_bank_sel_delayed;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) pwm_b_bank_sel_delay (.clk(clk), .in(pwm_b_rd_addr[0]), .out(pwm_b_bank_sel_delayed));
wire [LOGN-1:0] pwm_c_rd_addr;
assign pwm_m_read_addr_bank0 = pwm_c_rd_addr[LOGN-1:1];
assign pwm_m_read_addr_bank1 = pwm_c_rd_addr[LOGN-1:1];
assign pwm_e1_read_addr_bank0 = pwm_c_rd_addr[LOGN-1:1];
assign pwm_e1_read_addr_bank1 = pwm_c_rd_addr[LOGN-1:1];
wire pwm_c_bank_sel_delayed;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) pwm_c_bank_sel_delay (.clk(clk), .in(pwm_c_rd_addr[0]), .out(pwm_c_bank_sel_delayed));

assign pwm_m_write_addr_bank0   = pwm_result_wr_addr[LOGN-1:1];
assign pwm_m_write_addr_bank1   = pwm_result_wr_addr[LOGN-1:1];
assign pwm_key_write_addr_bank0 = pwm_result_wr_addr[LOGN-1:1];
assign pwm_key_write_addr_bank1 = pwm_result_wr_addr[LOGN-1:1];

assign pwm_m_wea_bank0   = pwm_r_wea & ~pwm_result_wr_addr[0];
assign pwm_m_wea_bank1   = pwm_r_wea &  pwm_result_wr_addr[0];
assign pwm_key_wea_bank0 = pwm_r_wea & ~pwm_result_wr_addr[0];
assign pwm_key_wea_bank1 = pwm_r_wea &  pwm_result_wr_addr[0];

assign pwm_m_wr_data_bank0   = pwm_c0_wr_data;
assign pwm_m_wr_data_bank1   = pwm_c0_wr_data;
assign pwm_key_wr_data_bank0 = pwm_c1_wr_data;
assign pwm_key_wr_data_bank1 = pwm_c1_wr_data;
generate
if (SCHEME == 0) begin : g_pwm_pk
  // Public-key PWM (vendor, unmodified): two multiply lanes (c0 and c1).
  PWM #(
      .LOGQ(LOGQ),
      .LOGN(LOGN),
      .W(W),
      .M(M)
    ) pwm (
      .clk(clk),
      .rst(pwm_rst),

      .q_m(qm),
      .current_k(current_k),

      // a bram read port:
      .a_bram_rd_addr(pwm_a_rd_addr),
      .a_bram_rd_data(pwm_a_bank_sel_delayed ? ntt_v_rd_data_bank1 : ntt_v_rd_data_bank0),

      // b bram read port:
      .b_bram_rd_addr(pwm_b_rd_addr),
      .b0_bram_rd_data(pwm_b_bank_sel_delayed ? ntt_key_rd_data_bank1 : ntt_key_rd_data_bank0),
      .b1_bram_rd_data(fft_im_rd_data),

      // c bram read port:
      .c_bram_rd_addr(pwm_c_rd_addr),
      .c0_bram_rd_data(pwm_c_bank_sel_delayed ? ntt_m_rd_data_bank1 : ntt_m_rd_data_bank0),
      .c1_bram_rd_data(pwm_c_bank_sel_delayed ? ntt_e1_rd_data_bank1 : ntt_e1_rd_data_bank0),

      // result bram write port:
      .result_bram_wr_addr(pwm_result_wr_addr),
      .result0_bram_wr_data(pwm_c0_wr_data),
      .result1_bram_wr_data(pwm_c1_wr_data),
      .result_bram_wea(pwm_r_wea),

      // connection for NTT BF
      .pwm_bf0_ina(pwm_bf0_ina),
      .pwm_bf0_inb(pwm_bf0_inb),
      .pwm_bf0_tw(pwm_bf0_tw),
      .pwm_bf0_result(pwm_bf0_result),
      .pwm_bf1_ina(pwm_bf1_ina),
      .pwm_bf1_inb(pwm_bf1_inb),
      .pwm_bf1_tw(pwm_bf1_tw),
      .pwm_bf1_result(pwm_bf1_result),

      .done(pwm_done)
    );
end else begin : g_pwm_sk
  // Secret-key PWM (Rung 6c): single multiply lane (BF0) + negate-b + c1=a
  // passthrough. Drops the b1(FFT_IM)/c1(NTT_E1) reads; BF1 squares the key
  // for the relinearization key and is otherwise held at zero.
  PWMSk #(
      .LOGQ(LOGQ),
      .LOGN(LOGN),
      .W(W),
      .M(M)
    ) pwm (
      .clk(clk),
      .rst(pwm_rst),

      .q_m(qm),
      .current_k(current_k),
      .negate(pwm_negate),
      .enc(pwm_enc),
      .scalar_en(pwm_gad),
      .scalar(k_gad),
      .square(pwm_square),
      .perm(pwm_perm),
      .perm_h(k_perm_h),

      .a_bram_rd_addr(pwm_a_rd_addr),
      .a_bram_rd_data(pwm_a_bank_sel_delayed ? ntt_v_rd_data_bank1 : ntt_v_rd_data_bank0),

      .b_bram_rd_addr(pwm_b_rd_addr),
      .b0_bram_rd_data(pwm_b_bank_sel_delayed ? ntt_key_rd_data_bank1 : ntt_key_rd_data_bank0),
      .b1_bram_rd_data(fft_im_rd_data),

      .c_bram_rd_addr(pwm_c_rd_addr),
      .c0_bram_rd_data(pwm_c_bank_sel_delayed ? ntt_m_rd_data_bank1 : ntt_m_rd_data_bank0),

      .result_bram_wr_addr(pwm_result_wr_addr),
      .result0_bram_wr_data(pwm_c0_wr_data),
      .result1_bram_wr_data(pwm_c1_wr_data),
      .result_bram_wea(pwm_r_wea),

      .pwm_bf0_ina(pwm_bf0_ina),
      .pwm_bf0_inb(pwm_bf0_inb),
      .pwm_bf0_tw(pwm_bf0_tw),
      .pwm_bf0_result(pwm_bf0_result),
      .pwm_bf1_ina(pwm_bf1_ina),
      .pwm_bf1_inb(pwm_bf1_inb),
      .pwm_bf1_tw(pwm_bf1_tw),
      .pwm_bf1_result(pwm_bf1_result),

      .done(pwm_done)
    );
end
endgenerate

/******************** PRNG and Sampling unit ***************/
wire [LOGN-1:0] sampled_e0_bram_wr_addr,sampled_e1_bram_wr_addr, sampled_v_bram_wr_addr;
wire [5:0] sampled_e0, sampled_e1;
wire [1:0] sampled_v;
wire sampled_e0_wea, sampled_e1_wea, sampled_v_wea;

reg random_sampling_rst_1DP;
always @(posedge clk) begin
  if(rst)
    random_sampling_rst_1DP <= 1;
  else
    random_sampling_rst_1DP <= random_sampling_rst;
end

// C'-2 free-run PRNG reseed pulse.  Default policy = reseed every sampling pass,
// which reproduces the pre-C'-2 per-pass-reload keystream (each pass restarts
// from its `seed`) so the standalone sampler/round-trip goldens are unchanged.
// A 1-cycle pulse at the pass-release edge (random_sampling_rst_1DP 1->0), where
// `random_sampling_seed` is already valid (same instant the retired per-pass
// adapter reloaded).  The adapter masks its `random_valid` on this pulse so no
// stale word is consumed, then re-warms and resumes at word0.  Activating true
// free-run (SUPPRESS this pulse for a/e0 passes; inject a CSRNG-sourced seed
// after keygen) is a later walker (fhe_microseq) step: it will thread a
// reseed-enable + seed-select control down through ComputeCoreWrapper to gate
// this pulse and pick the seed source. Until then this default reseeds every pass.
reg random_sampling_rst_2DP;
always @(posedge clk) begin
  if(rst)
    random_sampling_rst_2DP <= 1;
  else
    random_sampling_rst_2DP <= random_sampling_rst_1DP;
end
wire random_sampling_reseed;
// Gate the per-pass reseed pulse with reseed_en: when the walker drops reseed_en
// for a/e0 passes, no reload fires and the Trivium free-runs. Default (reseed_en=1)
// reseeds every pass, reproducing the pre-C'-2 keystream.
assign random_sampling_reseed = (random_sampling_rst_2DP & ~random_sampling_rst_1DP) & reseed_en;

RandomSampling #(.LOGN(LOGN),.LOGQ(54),.M(17),.W(24)) random_sampling (
    .clk(clk),
    .rst(random_sampling_rst_1DP),
    .sample_errors(sample_errors),

    .prng_rst(prng_rst_i),             // Trivium reset DECOUPLED from per-EXE core rst
    .reseed(random_sampling_reseed),   // per-pass reseed (gated by reseed_en)
    .seed(random_sampling_seed),
    .current_k(current_k),
    .qm(qm),

    // write interface v
    .wr_addr_v(sampled_v_bram_wr_addr),
    .wr_data_v(sampled_v),
    .wea_v(sampled_v_wea),

    // write interface e0
    .wr_addr_e0(sampled_e0_bram_wr_addr),
    .wr_data_e0(sampled_e0),
    .wea_e0(sampled_e0_wea),

    // write interface e1
    .wr_addr_e1(sampled_e1_bram_wr_addr),
    .wr_data_e1(sampled_e1),
    .wea_e1(sampled_e1_wea),

    // write interface pk1
    .wr_addr_pk1(fft_im_wr_addr),
    .wr_data_pk1(fft_im_wr_data),
    .wea_pk1(fft_im_wea),

    .done(random_sampling_done)
  );

wire ext_error_bram_wea;
assign ext_error_bram_wea = wea_ext && bram_sel == ERROR_BRAM_ID;
assign e0_bram_wea     = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e0_wea          : ext_error_bram_wea;
assign e1_bram_wea     = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e1_wea          : ext_error_bram_wea;
assign v_bram_wea      = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_v_wea           : ext_error_bram_wea;
assign e0_bram_wr_data = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e0              : dina_ext[11:6];
assign e1_bram_wr_data = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e1              : dina_ext[5:0];
assign v_bram_wr_data  = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_v               : dina_ext[13:12];
assign e0_bram_wr_addr = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e0_bram_wr_addr : ext_rdwr_addr[LOGN-1:0];
assign e1_bram_wr_addr = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_e1_bram_wr_addr : ext_rdwr_addr[LOGN-1:0];
assign v_bram_wr_addr  = (~random_sampling_rst || !PROVIDE_DEBUG_IO) ? sampled_v_bram_wr_addr  : ext_rdwr_addr[LOGN-1:0];


/******************** Integer to Floating-Point Unit ***************/
wire [LOGN-1:0] i2f_rd_addr;
assign i2f_m_read_addr_bank0 = i2f_rd_addr[LOGN-1:1];
assign i2f_m_read_addr_bank1 = i2f_rd_addr[LOGN-1:1];
wire i2f_bank_sel_delayed;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) i2f_bank_sel_delay (.clk(clk), .in(i2f_rd_addr[0]), .out(i2f_bank_sel_delayed));

wire [LOGN-1:0] i2f_write_addr;
assign i2f_write_addr_bank0 = i2f_write_addr[LOGN-1:1];
assign i2f_write_addr_bank1 = i2f_write_addr[LOGN-1:1];
wire [2*FLP_WORDSIZE-1:0] i2f_write_data;
assign i2f_wr_data_bank0 = i2f_write_data;
assign i2f_wr_data_bank1 = i2f_write_data;
wire i2f_wea;
assign i2f_wea_bank0 = i2f_wea & ~i2f_write_addr[0];
assign i2f_wea_bank1 = i2f_wea &  i2f_write_addr[0];

IntToFlPWrapper #(
    .LOGN(LOGN),
    .LOGQ(LOGQ),
    .W(W),
    .M(M)
  ) int_to_flp (
    .clk(clk),
    .rst(i2f_rst),
    .current_k(current_k),
    .q_m(qm),
    .scale_power(scale_i2f),

    // message read bram:
    .bram_rd_addr(i2f_rd_addr),
    .bram_rd_data(i2f_bank_sel_delayed ? ntt_m_rd_data_bank1 : ntt_m_rd_data_bank0),

    // fft write bram:
    .bram_wr_addr(i2f_write_addr),
    .bram_wr_data(i2f_write_data),
    .bram_wea(i2f_wea),

    .done(i2f_done)
  ); 


/******************** Read logic for Debug and DMA interface ***************/
// The bank read data arrives BRAM_RD_LAT cycles after its address, so select it
// with the bank and address bits of that read, like the DMA port below. A
// reader that holds its address (one word per three steps) sees no change; one
// that issues an address every cycle gets each word from the right bank.
wire [2:0] ext_rd_sel;
wire [1:0] ext_rd_lo;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(5)) ext_rd_sel_delay (.clk(clk), .in({bram_sel, ext_rdwr_addr[1:0]}), .out({ext_rd_sel, ext_rd_lo}));
assign doutb_ext = !PROVIDE_DEBUG_IO ? 64'dX :  
                   ext_rd_sel == FFT_BRAM_ID     ? (ext_rd_lo[1] == 0 ? (ext_rd_lo[0] == 0 ? fft_rd_data_bank0[2*FLP_WORDSIZE-1:FLP_WORDSIZE] : fft_rd_data_bank0[FLP_WORDSIZE-1:0]) :
                                                                          (ext_rd_lo[0] == 0 ? fft_rd_data_bank1[2*FLP_WORDSIZE-1:FLP_WORDSIZE] : fft_rd_data_bank1[FLP_WORDSIZE-1:0])) :
                   ext_rd_sel == NTT_MSG_BRAM_ID ? (ext_rd_lo[0] == 0 ? {10'd0, ntt_m_rd_data_bank0}  : {10'd0, ntt_m_rd_data_bank1}) : 
                   // K holds the secret key with SRAM_REUSE: never read out.
                   ext_rd_sel == NTT_V_BRAM_ID   ? (SRAM_REUSE ? 64'd0 : ext_rd_lo[0] == 0 ? {10'd0, ntt_v_rd_data_bank0}  : {10'd0, ntt_v_rd_data_bank1}) : 
                   ext_rd_sel == NTT_E1_BRAM_ID  ? (ext_rd_lo[0] == 0 ? {10'd0, ntt_e1_rd_data_bank0} : {10'd0, ntt_e1_rd_data_bank1}) : 
                   ext_rd_sel == NTT_KEY_BRAM_ID ? (ext_rd_lo[0] == 0 ? {10'd0, ntt_key_rd_data_bank0} : {10'd0, ntt_key_rd_data_bank1}) : 
                   ext_rd_sel == ERROR_BRAM_ID   ? {50'd0, v_bram_rd_data, e0_bram_rd_data, e1_bram_rd_data} : 
                   ext_rd_sel == FFT_IM_BRAM_ID  ? {10'd0, fft_im_rd_data} :
                   64'd0;

wire dma_rd_bank_sel, dma_rd_bank_sel_fft;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(2)) dma_rd_bank_sel_delay (.clk(clk), .in(dma_rdwr_addr[1:0]), .out({dma_rd_bank_sel_fft, dma_rd_bank_sel}));
assign doutb_dma = dma_bram_sel == DMA_FFT_BRAM_ID ? (dma_rd_bank_sel_fft == 0 ? (dma_rd_bank_sel == 0 ? fft_rd_data_bank0[2*FLP_WORDSIZE-1:FLP_WORDSIZE] : fft_rd_data_bank0[FLP_WORDSIZE-1:0]) :
                                                                                 (dma_rd_bank_sel == 0 ? fft_rd_data_bank1[2*FLP_WORDSIZE-1:FLP_WORDSIZE] : fft_rd_data_bank1[FLP_WORDSIZE-1:0])) :
                   dma_bram_sel == DMA_MSG_BRAM_ID ? (dma_rd_bank_sel == 0 ? {10'd0, ntt_m_rd_data_bank0}   : {10'd0, ntt_m_rd_data_bank1}) :  
                   dma_bram_sel == DMA_KEY_BRAM_ID ? (dma_rd_bank_sel == 0 ? {10'd0, ntt_key_rd_data_bank0} : {10'd0, ntt_key_rd_data_bank1}) : 
                   64'dX; // V BRAM is write-only via dma


// Sample and residue fields share M without read-modify-write. The e0 sample
// remains indexed in coefficient order across in-place transforms. The KEYGEN
// sample pass writes K.sample instead (one_limb_key).
wire sample_write = !random_sampling_rst && !k_kg && e0_bram_wea;
wire sample_read_bank;
DelayRegister #(.CYCLE_COUNT(BRAM_RD_LAT), .BITWIDTH(1)) sample_bank_delay
  (.clk(clk), .in(e0_bram_rd_addr[0]), .out(sample_read_bank));
assign sample_read_data = sample_read_bank ? m_aloha_mem.ntt_msg1_doutb[63:56] : m_aloha_mem.ntt_msg0_doutb[63:56];
generate if (SRAM_REUSE) begin : shared_message
assign m_aloha_mem.ntt_msg0_wea = sample_write ? !e0_bram_wr_addr[0] :
  (msg0_wea && !(!transform_rst && do_fft));
assign m_aloha_mem.ntt_msg0_mask = sample_write ? 8'h80 : 8'h7f;
assign m_aloha_mem.ntt_msg0_addra = sample_write ? e0_bram_wr_addr[LOGN-1:1] : msg0_addra;
assign m_aloha_mem.ntt_msg0_dina = sample_write ? {2'd0,e0_bram_wr_data,56'd0} : {10'd0,msg0_dina};
assign m_aloha_mem.ntt_msg0_addrb = !rns_rst ? e0_bram_rd_addr[LOGN-1:1] : msg0_addrb;
assign m_aloha_mem.ntt_msg1_wea = sample_write ? e0_bram_wr_addr[0] :
  (msg1_wea && !(!transform_rst && do_fft));
assign m_aloha_mem.ntt_msg1_mask = sample_write ? 8'h80 : 8'h7f;
assign m_aloha_mem.ntt_msg1_addra = sample_write ? e0_bram_wr_addr[LOGN-1:1] : msg1_addra;
assign m_aloha_mem.ntt_msg1_dina = sample_write ? {2'd0,e0_bram_wr_data,56'd0} : {10'd0,msg1_dina};
assign m_aloha_mem.ntt_msg1_addrb = !rns_rst ? e0_bram_rd_addr[LOGN-1:1] : msg1_addrb;

end else begin : reference_message
assign m_aloha_mem.ntt_msg0_wea = msg0_wea;
assign m_aloha_mem.ntt_msg0_addra = msg0_addra;
assign m_aloha_mem.ntt_msg0_addrb = msg0_addrb;
assign m_aloha_mem.ntt_msg0_dina = msg0_dina;
assign m_aloha_mem.ntt_msg0_mask = 8'h7f;
assign m_aloha_mem.ntt_msg1_wea = msg1_wea;
assign m_aloha_mem.ntt_msg1_addra = msg1_addra;
assign m_aloha_mem.ntt_msg1_addrb = msg1_addrb;
assign m_aloha_mem.ntt_msg1_dina = msg1_dina;
assign m_aloha_mem.ntt_msg1_mask = 8'h7f;
end endgenerate

endmodule
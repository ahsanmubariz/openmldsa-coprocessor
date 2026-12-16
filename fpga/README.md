# FPGA target (M4) — planned

Primary: **Arty A7-100T (XC7A100T)**, Vivado flow, host driven over UART
(UART→Wishbone bridge per docs/register_map.md). A Python host driver
(`host/`) replays the same ACVP vectors used in simulation.

Second target (open flow): openXC7 or Yosys + nextpnr-ecp5 on ECP5-85F.

Planned contents:
- `arty_a7/` — top wrapper, constraints (XDC), build script (Tcl),
  UART bridge RTL ( Wishbone B4 classic slave side per register map).
- `host/` — Python driver: vector replay over serial, cycle/Fmax reporting.

Nothing here is built yet; M2 (simulation-only Verify) gates M4.
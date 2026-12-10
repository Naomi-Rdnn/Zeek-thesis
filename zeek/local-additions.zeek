##! Append these lines to /opt/zeek/share/zeek/site/local.zeek
##! and copy the thesis/ folder to /opt/zeek/share/zeek/site/thesis/

# --- logs as JSON (Filebeat's Zeek module reads both, JSON is simpler) ---
@load policy/tuning/json-logs

# --- measurement quality: did the SPAN port / Zeek drop packets? ---
@load policy/misc/capture-loss     # capture_loss.log  (report it in the thesis!)
@load policy/misc/stats            # stats.log

# --- BASELINE detectors to compare your scripts against ---
@load policy/protocols/ssh/detect-bruteforcing
# Scan baseline (scan.zeek was removed from Zeek 6.1+). Install once with:
#   zkg install zeek/ncsa/bro-simple-scan
# then uncomment:
# @load packages

# --- your networks (CHANGE to your lab addressing) ---
# 10.0.151.0/24 = monitored lab network (through OVS br0)
redef Site::local_nets += { 10.0.151.0/24 };

# --- the thesis package ---
@load thesis

# Hosts whose traffic must not be counted as an attacker
# (the DNS resolver forwards client queries, the ELK/Zeek boxes talk a lot)
# 10.0.151.10 = the Zeek box's own ens37 (better: remove that address)
redef Thesis::ignore_src += { 10.0.151.10/32 };

# Network knowledge from the benign capture (analysis/make_netinfo.py):
# @load ./netinfo.zeek

# After calibration, put the chosen thresholds here, e.g.:
# redef Thesis::port_scan_threshold = { [1min] = 12.0, [5min] = 18.0, [15min] = 22.0 };

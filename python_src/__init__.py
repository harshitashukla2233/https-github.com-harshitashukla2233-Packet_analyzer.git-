"""
python_src – Python translation of the Packet Analyzer C++ codebase.

Module structure mirrors the C++ header/source layout:

  types.py             ← types.h  + types.cpp
  pcap_reader.py       ← pcap_reader.h  + pcap_reader.cpp
  packet_parser.py     ← packet_parser.h + packet_parser.cpp
  sni_extractor.py     ← sni_extractor.h + sni_extractor.cpp
  connection_tracker.py← connection_tracker.h + connection_tracker.cpp
  rule_manager.py      ← rule_manager.h + rule_manager.cpp
  thread_safe_queue.py ← thread_safe_queue.h  (template class)
  fast_path.py         ← fast_path.h + fast_path.cpp
  load_balancer.py     ← load_balancer.h + load_balancer.cpp
  dpi_engine.py        ← dpi_engine.h + dpi_engine.cpp

Entry points:
  main.py          ← main.cpp         (simple single-threaded viewer)
  main_simple.py   ← main_simple.cpp  (one-liner SNI test)
  main_working.py  ← main_working.cpp (single-threaded DPI + blocking)
  main_dpi.py      ← main_dpi.cpp     (full multi-threaded DPI)
  dpi_mt.py        ← dpi_mt.cpp       (self-contained MT DPI)
"""

# MQueez: Specification-Driven Fuzzing for MQTT Broker

This repository contains the prototype implementation (**MQueez**, implemented as `MQSpecFuzz.py`) for the paper *"MQueez: Specification-Driven Fuzzing for MQTT Broker"*.

MQueez is a specification-driven, black-box fuzzer for MQTT brokers that addresses two core limitations of existing protocol fuzzers: maintaining valid stateful interactions under complex MQTT constraints, and prioritizing high-risk protocol fields during mutation without source-code instrumentation.

> **Naming note:** In the source code and internal data files, the Interaction Constraints Model (**ICM**) is also referred to as `IPM` (e.g., `libs/IPM_Packet.py`).

## Key Components

1. **LLM-Assisted Specification Conversion (`Specification_Extrator/`)**
   Extracts normative statements from MQTT specifications (using GPT-4, `gpt-4-1106-preview`, in the paper) and converts them into structured, machine-executable constraints stored in:
   - `parameter_constraint.json` — **57** intra-packet field constraints ($C_{\text{field}}$)
   - `sequence_constraint.json` — **37** interaction/sequence constraints ($C_{\text{interaction}}$)
2. **Interaction Constraints Model (`libs/IPM_Packet.py`)**
   Models MQTT v5 interactions as six intra-phase state models and one inter-phase model (**49 nodes**, **140 edges**, **91 constraint-bearing edges**):

   | Model | Nodes | Edges | Constraint Edges |
   | :--- | ---: | ---: | ---: |
   | Authentication phase | 8 | 25 | 22 |
   | Publish phase | 9 | 50 | 40 |
   | Ping phase | 6 | 6 | 3 |
   | Subscribe phase | 6 | 13 | 5 |
   | Unsubscribe phase | 6 | 17 | 9 |
   | Disconnect phase | 5 | 9 | 7 |
   | Inter-phase model | 9 | 20 | 5 |
   | **Total** | **49** | **140** | **91** |

3. **Constraint-Guided Mutation & Dynamic Energy Allocation (`libs/Mutation_Operator.py`)**
   Traverses the ICM to generate compliant interaction sequences, applies sequence- and field-level compliance/violation mutations, and dynamically allocates mutation energy per field over a sliding feedback window. For field $i$, let $p_N$, $p_A$, and $p_I$ denote the empirical proportions of normal ($N$), abnormal non-interrupting ($A$), and connection-interrupting ($I$) responses ($p_N + p_A + p_I = 1$):

   $$U_i = (p_A + \mu \cdot p_I) \cdot (p_N + p_A) \cdot (1 - p_I)^\gamma$$

   Default settings in `Mutation_Space`:
   - `window_size = 300`
   - `warmup_per_field = 30`
   - `epsilon = 0.05`
   - `interruption_sensitivity` ($\mu$) `= 0.25`
   - `interruption_penalty_gamma` ($\gamma$) `= 4.0`

4. **MQTT Codec & Bug Detection (`mqtt_coder/`, `mqtt_decoder/`, `mqtt_decoder_mqttcodec/`, `MQSpecFuzz.py`)**
   Encodes mutated MQTT v5 packets, parses broker responses (adapted from FUME's encoder/decoder), and monitors for crashes and DoS symptoms (broker process exit status, socket reset/refused errors, repeated timeout heuristics), logging events and PCAP traces.

## Repository Structure

```text
.
├── MQSpecFuzz.py                  # Main MQueez fuzzer entry point
├── config.json                    # Runtime configuration for MQSpecFuzz
├── parameter_constraint.json      # Structured field constraints (57 entries)
├── sequence_constraint.json       # Structured sequence constraints (37 entries)
├── requirements.txt               # Python dependencies
├── pwfile.example                 # Example Mosquitto password file (test1/testpassword)
├── radamsa                        # Bundled x86-64 Linux radamsa binary
├── libs/
│   ├── IPM_Packet.py              # ICM phase models, construction, and traversal
│   ├── Mutation_Operator.py       # Parameter/sequence operators and dynamic energy model
│   ├── Seed_Selection.py          # Seed pool management
│   ├── config.py                  # ConfigManager singleton loading config.json
│   └── utils.py                   # Networking, process control, and PCAP/logging helpers
├── mqtt_coder/                    # MQTT v5 packet encoders
├── mqtt_decoder/                  # MQTT v5 packet decoders
├── mqtt_decoder_mqttcodec/        # Node.js mqtt-codec decoder bridge
├── Specification_Extrator/        # MQTT v3.1.1 / v5 spec extraction, prompts, and LLM outputs
├── tools/
│   ├── validate_icm.py            # Offline schema, ICM, constraint, and wire-level validation
│   ├── run_real_mosquitto_test.py # Long-running fuzzing runner against Mosquitto
│   ├── run_packet_energy_diagnostic.py     # Per-packet mutation-energy diagnostic
│   ├── calibrate_checkpoints_mosquitto.py  # (gamma, mu) hyperparameter calibration script
│   └── probe_constraint_broker.py # Send a model-derived boundary probe to a running broker
├── tests/
│   └── test_sequence_operator.py  # Unit tests for Sequence_Operator defaults and violations
├── bug_reproduce_package/         # Standalone packet replay and PCAP conversion utilities
├── dockers/                       # Dockerfiles/configs for Mosquitto, FlashMQ, and Emitter
├── data/                          # Seed templates, sample captures, and analysis scripts
├── imgs/                          # Rendered ICM phase diagrams
├── mpfuzzer.py                    # Legacy entry point (superseded by MQSpecFuzz.py)
└── config.ini                     # Legacy config for mpfuzzer.py
```

## Requirements & Installation

- **OS:** Linux (experiments ran on Ubuntu 22.04 LTS; the bundled `radamsa` binary is x86-64 Linux ELF).
- **Python:** Python 3 (verified with Python 3.12).
- **Optional:**
  - System `graphviz` if rendering DOT state-machine images (`state_machine*.png`).
  - Node.js for `mqtt_decoder_mqttcodec/`.
  - Docker for building/running broker containers in `dockers/`.
  - A local MQTT broker (e.g., Mosquitto) for live fuzzing.

Install Python dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configuration

`MQSpecFuzz.py` reads `config.json`. Before running live fuzzing, update `mqtt_broker_start_cmd` to point to your local broker launch command and verify `sut-info`:

- `fuzzing_setting`: `use_setting` (`"fuzzing_round"` or `"fuzzing_time"` in hours), `fuzzing_round`, `fuzzing_time`, `enable_save_response_to_csv`.
- `sut-info`: `host`, `port`, `user`, `password`, `version` (defaults to `127.0.0.1:1883`, MQTT v5, authenticated test account `test1` / `testpassword` matching `pwfile.example`).
- `mutation-settings`:
  - `trigger_priority`: transition selection weights (`compliance`, `mutated`, `phase_to_phase`, `phase_to_packet`).
  - `parameter_mutation_rate`, `sequence_mutation_rate`, `parameter_constraint_mutation_rate`.
  - `parameter_mutator_select_rate`: weights for `single_radamsa_mutator`, `multiple_radamsa_mutator`, and `add_fields`.
  - `expect_response_mode`: `"protocol"` (MQTT-semantics-aware waiting; recommended) or `"paired"`.
  - `reward_no_feedback_empty`: whether empty responses with no expected reply count as feedback (`false` by default).
  - `log_wire_flag_patch`: diagnostic logging flag (`false` by default).
- `time_settings`: `sleep_time`, `timeout_limit`, `broker_start_delay`.
- `protect_for_overload`: protocol-error threshold before restarting the broker.
- `mqtt_broker_start_cmd`: shell command used to launch/restart the target broker (update the default path in `config.json` for your machine).

> **LLM extraction note:** Pre-converted constraint files (`parameter_constraint.json` and `sequence_constraint.json`) are already included, so no LLM API calls are needed to run MQueez. If you re-run scripts under `Specification_Extrator/`, supply your own API credentials via your local environment/configuration and avoid committing secrets.

## Quick Start & Usage

### 1. Offline Verification (No Broker Required)

Validate constraint JSON schemas, ICM construction/traversal, constraint semantics, and wire-level encoding:

```bash
python3 tools/validate_icm.py
```

Run the unit tests:

```bash
python3 -m unittest tests/test_sequence_operator.py
```

### 2. Run MQueez Against a Local Broker

After editing `config.json` (especially `mqtt_broker_start_cmd` and `sut-info`):

```bash
python3 MQSpecFuzz.py
```

Alternatively, use the Mosquitto test runner (uses `runtime/mosquitto/mosquitto.sh` or system `mosquitto` if `--broker-cmd` is omitted):

```bash
python3 tools/run_real_mosquitto_test.py \
  --hours 1.0 \
  --broker-cmd "<path-to-mosquitto-cmd>" \
  --run-dir data/runs/mosquitto_test \
  --expect-response-mode protocol
```

Key flags: `--hours`, `--broker-cmd`, `--run-dir`, `--seed`, `--stats-interval`, `--allow-existing-broker`, `--expect-response-mode {protocol,paired}`, `--reward-no-feedback-empty`.

### 3. Diagnostic, Calibration & Probe Tools

**Per-packet dynamic energy diagnostic** (evaluates field energy convergence per packet target with constraint-negating mutations disabled):

```bash
python3 tools/run_packet_energy_diagnostic.py \
  --rounds 1667 \
  --targets PUBLISH SUBSCRIBE UNSUBSCRIBE CONNECT PUBREL DISCONNECT \
  --broker-cmd "<path-to-mosquitto-cmd>" \
  --run-dir data/runs/packet_energy
```

**Hyperparameter calibration on Mosquitto** (evaluates five $(\gamma, \mu)$ checkpoints on `PUBLISH` and `SUBSCRIBE`):

```bash
python3 tools/calibrate_checkpoints_mosquitto.py \
  --rounds 300 \
  --targets PUBLISH SUBSCRIBE \
  --broker-cmd "<path-to-mosquitto-cmd>" \
  --out-dir data/runs/calibration
```

**Single boundary probe against a running broker**:

```bash
python3 tools/probe_constraint_broker.py --host 127.0.0.1 --port 1883
```

**Bug reproduction helpers (`bug_reproduce_package/`)** include `bug_re.py`, `save_hex_to_pcap.py`, and `caculate_seauence_count.py`.

## Summary of Key Evaluation Results

Evaluated in the paper across six modern MQTT brokers spanning five languages — Mosquitto 2.0.18 (C), HiveMQ 2024.3 (Java), EMQX 5.6.0 (Erlang), KMQTT 0.4.6 (Kotlin), VerneMQ 2.0.0 (Erlang), and FlashMQ 1.11.0 (C++) — plus vulnerable releases Mosquitto 1.6.3, Mosquitto 2.0.7, and VerneMQ 1.11.0.

### Interaction Compliance (10,000 Rounds)

| Method | Completion Rate | Interruption Rate | Max. Depth | Avg. Depth | ICM Edge Coverage |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **MQueez** | **86.76%** | **13.24%** | **24** | 3.4092 | 117/140 |
| MQueez-no-ICM | 49.98% | 50.02% | 12 | 5.2170 | -- |
| FUME | 67.56% | 32.44% | 14 | 2.1758 | -- |
| boofuzz | 61.53% | 38.47% | 4 | 2.1422 | -- |
| PEACH | 32.52% | 67.48% | 4 | 2.0460 | -- |
| MQueez-ICM (generation only, 1,000 rounds) | 84.90% | 15.10% | 13 | 2.9440 | 117/140 |
| MQueez-ICM, no-close (generation only, 1,000 rounds) | 100.00% | 0.00% | 16 | 3.6120 | 72/129 |

### Hyperparameter Calibration & Dynamic Energy Allocation

On Mosquitto (300 rounds on `PUBLISH` and `SUBSCRIBE`), $(\gamma = 4.0, \mu = 0.25)$ balances suppression of brittle 1-bit flags against boundary exploration of complex string fields: `Topic` leads `PUBLISH` (0.327), and `Topic` (0.313) together with `TopicNums` (0.614) receive 92.7% of `SUBSCRIBE` mutation energy.

### Known CVE Reproduction & Ablation Highlights (24 h per CVE)

- **CVE-2019-11779** (Mosquitto `SUBSCRIBE` stack overflow): Full MQueez triggers and confirms the vulnerability in **78.203 s** (while all four baseline fuzzers timed out at 86,400 s). Disabling dynamic energy allocation (`MQueez-no-EA`) slows confirmation to **2,655.091 s** (33.95x slower).
- **CVE-2021-34432** (Mosquitto zero-length `PUBLISH` topic crash): Full MQueez confirms in **1,011.942 s** (3.16x faster than `MQueez-no-EA` at 3,195.048 s).

## Authors

- Xinpeng Liu (Zhejiang University) — `liuxp@zju.edu.cn`
- Qinying Wang (EPFL) — `qinying.wang@epfl.ch`
- Peiyu Liu (Zhejiang University) — `liupeiyu@zju.edu.cn`
- Wenhai Wang (Zhejiang University, Zhejiang University NGICS Platform) — `zdzzlab@zju.edu.cn`
- Shouling Ji (Zhejiang University) — `sji@zju.edu.cn`

## Ethical Use

All fuzzing and reproduction tests target open-source MQTT brokers on local loopback (`127.0.0.1`) using dedicated test credentials (`test1` / `testpassword`). Do not run fuzzing campaigns against production brokers or systems you are not authorized to test.

## License

This project is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details. Bundled or adapted third-party components (such as Radamsa, FUME-derived codec/decoder code, and Node.js packages under `mqtt_decoder_mqttcodec/`) remain subject to their respective licenses.

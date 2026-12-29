# VerityID synthetic data dictionary

Schema version 1. Timestamps are UTC. CSV input types below describe values before preprocessing. Processed numerical columns contain floating-point standardized values. A training role of **derived** means a field contributes to feature construction or graph structure. Only the explicitly listed feature-matrix columns go into a numerical model.

## Account observations

`synthetic_identity_dataset.csv` has one row per registration. Blank history fields mean that no previous identifier was supplied.

| Field | Type | Meaning | Training role |
| --- | --- | --- | --- |
| user_id | string | Unique fictional account key | Join and graph index |
| full_name | string | Faker-generated name | Derived conflict count |
| email | string | Unique example.org address | Graph edge |
| phone_id | string | Non-dialable current phone identifier | Derived sharing and graph edge |
| previous_phone | optional string | Earlier phone reported at registration | Graph edge and subsequent sharing history |
| identity_number | string | Invented DEMO-SYN identifier | Token generation only |
| identity_token | string | Domain-separated keyed SHA-256 HMAC of the fictional identifier | Derived sharing and graph edge |
| date_of_birth | date | Simulated birth date | Derived conflict count |
| address | string | Invented address in Example Township | Derived conflict count |
| device_id | string | Current fictional device | Derived sharing and graph edge |
| previous_device | optional string | Earlier device reported at registration | Derived device count and graph edge |
| ip_address | string | Documentation IPv6 address under 2001:db8::/32 | Derived sharing, frequency and graph edge |
| registered_at | timestamp | Time at which these attributes became observable | Event order, split, derived time band |
| associated_accounts | integer | Distinct other accounts already linked through any current device, token, phone or IP | Explorer statistic |
| associated_devices | integer | Current device plus any declared previous device | Source of connected_devices |

## Identity matrix

`identity_features.csv` retains `user_id` for joining. The following columns are inputs. Sharing counts include the registering account and known earlier registrations.

| Field | Input type | Purpose |
| --- | --- | --- |
| device_accounts | integer | Accounts associated with the current device |
| token_accounts | integer | Accounts associated with the same keyed token |
| phone_accounts | integer | Accounts associated with the current phone |
| ip_accounts | integer | Accounts observed on the same IP |
| identity_conflicts | integer | Number of submitted name, birth date and address fields whose values differ from all prior values for this token |
| registrations_last_hour | integer | Registrations on this IP in the preceding 60 minutes, including this event |
| connected_devices | integer | Number of devices known for this account at registration |
| registration_period_day, registration_period_night | binary float | One-hot UTC time band from 06:00 through 17:59 or its complement. Only categories present in training appear as columns |

## Behavioral observations and matrix

`behavioral_dataset.csv` contains one row per simulated login. The matrix in `behavioral_features.csv` retains `session_id` for joining. Each direct numerical input and each derived numerical feature below is standardized using training statistics.

| Field | Input type | Meaning and units | Training role |
| --- | --- | --- | --- |
| session_id | string | Unique fictional session | Join |
| user_id | string | Owner of the simulated session | Group history and join |
| login_at | timestamp | Simulated login time | Ordering and time-deviation derivation |
| typing_speed | float | Average presses per minute | Input |
| key_press_duration | float | Mean key hold in milliseconds | Input |
| key_press_interval | float | Mean time between presses in milliseconds | Input |
| typing_rhythm_variation | float | Within-session timing variability in milliseconds | Input |
| mouse_speed | float | Mean pointer speed in CSS pixels per second | Input |
| mouse_distance | float | Total pointer travel in CSS pixels | Input |
| click_frequency | float | Clicks per second | Input |
| session_duration | float | Interaction duration in seconds | Input |
| device_change | binary integer | Simulated change of device | Input |
| unusual_login_time | binary integer | Login more than eight hours from the user's prior circular mean UTC login hour | Input |
| login_time_deviation | float | Shortest distance in hours from the prior circular mean, zero for an unknown baseline | Input |
| location_change | binary integer | Simulated change of login location | Input |
| failed_attempts | integer | Simulated failed attempts preceding the login | Input |
| prior_sessions | integer | Number of earlier observed sessions of this account | Derived input |
| typing_speed_delta | float | Current typing speed minus prior personal mean, presses/min | Derived input |
| hold_delta | float | Current key duration minus prior personal mean, ms | Derived input |
| rhythm_delta | float | Current rhythm variation minus prior personal mean, ms | Derived input |
| mouse_speed_delta | float | Current pointer speed minus prior personal mean, px/s | Derived input |

Cold starts have zero deviations and zero prior sessions. History updates after each observation, including during evaluation. This emulates a running baseline with unknown labels. It can drift if an account experiences repeated unauthorized sessions.

## Labels, splits and graph

| File | Fields and types | Purpose | Training role |
| --- | --- | --- | --- |
| identity_labels.csv | user_id (string), fraud_label (binary integer), scenario (string), group_id (string) | 0 genuine, 1 simulated fraud. Scenario describes the simulation. Group identifies an injected ring or uses the sentinel `none`. | Supervision, evaluation and split auditing only |
| behavioral_labels.csv | session_id (string), session_label (binary integer) | 0 normal, 1 simulated unauthorized | Evaluation and normal-training verification |
| dataset_splits.csv | dataset (string), record_id (string), split (string) | Namespaced key and train, validation or test assignment | Partition selection |
| graph_nodes.csv | node_id (string), node_type (string), value (string), node_index (integer) | Stable namespaced node key, semantic type, synthetic display value and contiguous zero-based index within type | Graph addressing |
| graph_edges.csv | source (string), target (string), relation (string), observed_at (timestamp) | User-to-attribute edge and earliest observation for that user/attribute pair | Typed, time-filtered adjacency |

The five edge types are `uses_device`, `connects_through`, `owns_phone`, `submits_identity` and `registers_with`. A token node contains the HMAC. Graph indices are local to the exported version.

## Reports

`dataset_metadata.json` records the schema version, synthetic provenance, UTC generation time, requested counts, class percentages, seed, feature order, training row counts, imputation medians, scaler means and scales, and categorical vocabulary. To reproduce a numeric column, fill missing values with its training median, subtract its training mean, and divide by its recorded scale.

`dataset_summary.json` contains measured class counts, account and session totals, and graph size. `quality_report.json` records required missing cells, invalid rows, duplicate keys, connected components, largest component size, split counts and named validation checks. `behavioral_distributions.png` plots generated typing speeds, key durations and mouse speeds. These reports are descriptive outputs.


# GraphSAGE identity fraud analysis

Phase 3 trains a heterogeneous GraphSAGE classifier on the existing Phase 2 account dataset. The administrator workspace provides model training, measured evaluation, explicit activation, account analysis and investigation. Registration queues an assessment after the account transaction commits. Historical assessments are retained in SQLite.

## Windows setup and training

From the existing project checkout, install the expanded Python dependencies and restart the backend. PyTorch and PyTorch Geometric support the installed Python 3.13 environment. The default implementation uses native PyTorch scatter operations and a CPU training path. The installed versions and completed run appear in the model metadata.

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m ml.training.train_graphsage
```

Use the command's `--help` flag to inspect the configurable settings. Defaults are two 64-dimensional GraphSAGE layers, dropout 0.3, Adam with learning rate 0.001, weighted cross-entropy, a maximum of 100 epochs, patience 15, seed 42, batch size 128 and up to 24 observed neighbors per attribute. `--device cuda` enables GPU execution when a compatible PyTorch CUDA installation and GPU are available.

```powershell
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open the admin portal, then **AI Fraud Detection**. **Training** launches a separate process and reports actual epoch losses and validation metrics. A filesystem lock permits one training worker at a time. Start requests are throttled per administrator. **Models** lists completed versions, their held-out metrics, plots and activation control. Activation validates artifact loading and updates the single active database record transactionally.

## Graph and feature methodology

The Phase 2 files undergo schema, key, edge, class and split checks before model construction. The pipeline reads the existing dataset version. It uses its raw account observations and saved split manifest to construct user, device, IP, phone, identity token and email nodes. Each relation has a reverse relation, allowing two-layer propagation from an earlier account through a shared attribute to a new account.

Each target account has a separate causal ego graph. An attribute's neighbors are bounded to the most recent configured number at the target's registration time. The target is always present. Users from other splits are excluded, including their earlier history. Identical attribute strings in different splits therefore refer to distinct graph instances. This is an inductive, cohort-isolated evaluation. Ordinary family devices and college networks remain in their own cohort graphs.

The Phase 2 feature matrix reflects the global chronology. Phase 3 recomputes the same numerical features within each cohort to match the isolated graph protocol. Numeric inputs are device, token, phone and IP account counts, conflicting identity field count, registration frequency over one hour, connected device count and a day/night registration indicator. An earlier neighbor retains its feature snapshot from its own registration. Attribute node inputs are the natural logarithm of one plus observed degree and a presence indicator. Degree uses only events visible at the target cutoff.

The training cohort alone fits the median imputer and standard scaler. The saved Joblib pipeline and feature schema are reused for unseen accounts. Identifiers, scenario labels, administrator outcomes and raw personal details contribute only to joins, observed relationship construction or conflict counts. The classifier receives the listed numeric inputs.

The architecture projects each node type into a common hidden space, applies two `HeteroConv` layers containing relation-specific `SAGEConv` operators, ReLU and dropout, and produces two user-class logits. Loss is applied only to the target user of each ego graph. Disconnected graph batches are cached, and batch order is shuffled each epoch. PyG documents the mean aggregation and heterogeneous graph APIs used here. [SAGEConv documentation](https://pytorch-geometric.readthedocs.io/en/latest/generated/torch_geometric.nn.conv.SAGEConv.html)

## Evaluation and thresholds

The delivered run `20261216T134332-4d78d002` completed 25 epochs with early stopping on dataset `4fb4674563b84b54b7a35b7beeca7204`. The held-out cohort contains 1,500 accounts. GraphSAGE measured accuracy 0.9307, precision 0.6264, recall 0.7600, F1 0.6867, ROC-AUC 0.8784 and PR-AUC 0.7521. Logistic Regression measured accuracy 0.9293, precision 0.6358, recall 0.6867, F1 0.6603, ROC-AUC 0.8645 and PR-AUC 0.7084. GraphSAGE improved recall, F1 and ranking metrics in this run, with lower precision and a higher test false-positive rate of 5.04% compared with 4.37% for the baseline.

The selected GraphSAGE threshold is score 47.99, with medium risk starting at 24.00. Validation false-positive rate was 4.22% against the requested 5% budget. That budget applies to validation selection and does not guarantee the same rate on later data. The model is delivered in the Ready state for explicit administrator activation.

Validation loss selects the checkpoint and controls early stopping. The test cohort is evaluated only after checkpoint and threshold selection. Logistic Regression uses the same recomputed account features, training normalization, split assignments and class weighting.

Both models select a high-risk threshold from validation scores by maximizing recall within the configured validation false-positive budget, default 5%. Precision and threshold break ties. Medium risk begins at the smaller of score 30 or half the chosen high-risk threshold. That medium boundary is an illustrative review policy. Operational false-positive tolerance requires domain validation. Scores are 100 times the model's positive-class softmax output and have no real-world probability calibration.

Reports contain accuracy, precision, recall, F1, ROC-AUC, PR-AUC as average precision, false-positive and false-negative rates and a confusion matrix. Separate ROC, precision-recall, confusion and loss figures are saved. Model reload consistency is checked against every held-out score before the model enters the registry.

Artifacts live in `backend/ml/artifacts/<model_version>/`. They include the checkpoint, model configuration and metadata, fitted preprocessing, feature schema, history, evaluation metrics, thresholds, baseline and plots. Metadata binds the run to its dataset version and file hashes. The **Evaluate saved model** action verifies those hashes and recomputes held-out GraphSAGE metrics with the saved weights and threshold. Dataset edits require a newly trained version.

## Operational decisions

Live assessment uses registration observations from operational accounts through the target's registration time. It supports previously unseen nodes through numeric features and observed adjacency. A complete unique account can be scored using its own attribute nodes. Missing required registration information produces an insufficient-data result with an empty score. With no active model, the application records model unavailability and directs the administrator to manual verification.

The **Predictions** page supports searching, filtering, pagination and account selection. Each prediction displays the model version, score, action, observed counts and investigation history. The graph masks all attribute identifiers and colors accounts with available risk categories. Connected accounts can be expanded. Counts and links are observations available to the model and are presented as descriptive indicators.

Low-risk assessments continue identity review. Medium-risk assessments request extra verification. High-risk assessments create an open GraphSAGE alert and block identity approval until the administrator resolves the investigation or records a false positive. Confirmed fraud remains a manual finding. Review actions and notes are audited. Account rejection and suspension remain explicit administrator operations.

The additive version-3 migration creates `fraud_predictions`, `model_registry` and a migration ledger. It preserves existing operational tables and records. A partial unique index enforces one active model. Activation, review and approval checks use the existing transaction and authorization boundary. The prediction table retains model version, score, indicators, review notes, reviewer and alert association. Background prediction failures are recorded for follow-up.

## Limitations and future evaluation

Synthetic scenarios and artificial class balance constrain what the measured performance establishes. A model can learn simulator characteristics, and the population of operational registrations may differ substantially. Genuine shared attributes occur in both classes, but the diversity of legitimate sharing in this simulation is limited. Capped neighborhoods omit some older connections in large networks. Registration-time scores use the account's original observation cutoff. Later activity analysis belongs to a separate assessment workflow.

Real deployment evaluation needs authorized representative data, reliable investigation labels, chronological and organization-level holdouts, calibrated thresholds, workload and false-positive measurement, drift monitoring and subgroup review. The model's operational score is an aid to investigation under these limits. Administrator feedback is stored for auditing and future curated evaluation.

## Verification

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider
cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
```

The tests cover authorization, missing models, incomplete observations, unknown nodes, causal graph prefixes, real model reload, manual review and approval gating. The browser test imports the most recent completed model into an isolated test registry and exercises activation, a real operational prediction, investigation, the data lab, consent and suspension. A completed trained artifact is required for that full browser workflow.


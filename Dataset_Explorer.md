Universal CSV exploration update
Apply to your existing project
Stop Streamlit. Copy the files from this update into the same relative locations:
- Replace app.py.
- Add edunet/datasets.py.
- Add edunet/ui/dataset_explorer.py.
- Replace tests/test_core.py and add tests/test_datasets.py for the test update.
Copy the actual files, not just their names. Keep your existing core.py, model
artifacts, training scripts, live capture modules, UI navigation/theme, assets,
data and virtual environment. The UI navigation/theme files from the earlier
redesign are still required. Start with python -m streamlit run app.py.
Student workflow
1. Open Dashboard & Traffic Analyzer.
2. Choose CSV encoding and delimiter, then upload a header-bearing CSV.
3. Leave the profile on Explore only for any network dataset, including CICIDS2017
   and custom CSVs. No pretrained models are loaded in this mode.
4. Inspect the first 1,000 rows, column types, missing cells, distinct-value counts,
   numeric statistics, and charts. Charts use at most the first 5,000 rows and are
   labeled accordingly. A trend uses row order, not an inferred time axis.
5. Select UNSW-NB15 only for data using that feature schema. Required names and
   numeric usability are checked against the loaded bundle's feature list.
6. Confirm the data uses the expected UNSW meanings and units, then click
   Analyze Traffic. Compare all three engine verdicts and download predictions.
Limits and compatibility
This accepts CSVs, not PCAP, Excel, archives, or arbitrary binary formats. Upload
size uses Streamlit's configured limit and processing remains in memory. Exploration
is not intrusion detection. Column names are trimmed/lowercased, as in the original
app. CSV encodings: UTF-8 (with optional BOM), Latin1, CP1252. Delimiters: comma,
semicolon, tab and pipe.

The UI does not convert CICIDS2017 features to UNSW features, invent missing
columns, or train new models during upload. Numeric name checks cannot establish
measurement semantics, units or detection validity on a new distribution. Units
must be verified against the dataset documentation. Even schema-compatible data
can be outside the model's learned distribution.

The original UNSW preprocessing/scaler/predict functions are unchanged. Partially
missing/nonfinite cells follow its saved zero replacement behavior, with a warning
showing the number of affected cells. A missing required column or a feature with
no finite values blocks prediction. Ground-truth labels are not required; uploaded
labels are preserved in the prediction export. New verdict-column names are prefixed
if they would overwrite an uploaded column.

Only the existing UNSW detection profile is enabled. CICIDS2017 detection requires
separately trained engines and preprocessing, plus an explicit compatible profile
in a future update. Existing models/ bundles still work. An optional models/unsw/
directory is preferred when present; simulator, tree inspector and feature explorer
use the same resolved directory. Live models remain separate and unchanged.

Changing the uploaded file, encoding, delimiter or profile clears the old scan and
unit confirmation. Changing model artifacts invalidates displayed results. Model
files come only from the trusted operator-controlled directory, never an upload.
Verification
36 tests passed, including the earlier 31 tests with analyzer interactions updated
for explicit profile selection and clicking Analyze Traffic. New checks cover
arbitrary/categorical CSVs without model loading, encoding errors, required feature
checks, legacy/profile paths, valid predictions and clearing stale results on a
new upload. Synthetic data verifies software behavior, not detection accuracy.
A browser check uploaded a custom CSV and displayed exploration without models.

Run python -m pytest -q from the project folder with the usual virtual environment
activated. No retraining is necessary for the existing UNSW profile.
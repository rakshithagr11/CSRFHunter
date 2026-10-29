import pandas as pd

FILE = "data/features_matrix.csv.xlsx"
df = pd.read_excel(FILE)

print("Column types:")
print(df.dtypes)
print()
print("Missing values per column:")
print(df.isna().sum())
print()
for col in df.columns:
    n = df[col].nunique()
    if n <= 5:
        print(f"--- {col} ({n} unique values) ---")
        print(df[col].value_counts())
import pandas as pd, numpy as np
df = pd.read_csv('data/cicids_merged.csv', low_memory=False)
df.columns = df.columns.str.strip()
print('shape:', df.shape)
print('label dist:', df['label'].value_counts().to_dict())
feat_cols = [c for c in df.select_dtypes(include=[np.number]).columns if c != 'label']
X = df[feat_cols].replace([np.inf,-np.inf], np.nan).fillna(0).values
y = df['label'].values
from sklearn.feature_selection import f_classif
F, _ = f_classif(X, y)
top5 = np.argsort(F)[-5:][::-1]
print('Top-5 discriminative features:')
for i in top5:
    print(f'  {feat_cols[i]}: F={F[i]:.1f}')

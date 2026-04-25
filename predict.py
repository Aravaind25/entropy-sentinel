import sys
import joblib
import base64
import pandas as pd
import warnings

warnings.filterwarnings('ignore')

try:
    # Receive Base64-encoded password from server.js
    encoded_password = sys.argv[1]
    password = base64.b64decode(encoded_password).decode('utf-8')

    # ── Feature Engineering (11 features matching sentinel_brain.pkl) ──
    length        = len(password)
    num_chars     = length                                           # FIX: was missing
    num_digits    = sum(c.isdigit() for c in password)
    num_upper     = sum(c.isupper() for c in password)
    num_lower     = sum(c.islower() for c in password)
    num_special   = sum(not c.isalnum() for c in password)
    num_vowels    = sum(c.lower() in 'aeiou' for c in password)     # FIX: was missing
    num_syllables = max(1, num_vowels)                               # FIX: was missing
    unique_chars  = len(set(password))
    digit_ratio   = num_digits   / length if length > 0 else 0
    special_ratio = num_special  / length if length > 0 else 0

    feature_names = [
        'length', 'num_chars', 'num_digits', 'num_upper', 'num_lower',
        'num_special', 'num_vowels', 'num_syllables',
        'unique_chars', 'digit_ratio', 'special_ratio'
    ]

    features_df = pd.DataFrame(
        [[length, num_chars, num_digits, num_upper, num_lower,
          num_special, num_vowels, num_syllables,
          unique_chars, digit_ratio, special_ratio]],
        columns=feature_names
    )

    # ── Load Model & Predict ──
    # Classes: 0 = Weak | 1 = Medium | 2 = Strong
    model = joblib.load('sentinel_brain.pkl')
    prediction = model.predict(features_df)
    print(prediction[0])

except Exception as e:
    print(f"ERROR: {str(e)}", file=sys.stderr)
    print(0)  # default to weak so the frontend never hangs

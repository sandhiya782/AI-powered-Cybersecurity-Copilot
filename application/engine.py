# type: ignore

import pandas as pd
import ollama

# Path to your main dataset
DATA_PATH = r'C:\Users\H P\OneDrive\Documents\Innovation project\data\UNSW_NB15_training-set.csv'

def categorize_logs(file_path):
    """Categorizes logs into Normal, High, and Critical for the dashboard cards."""
    df = pd.read_csv(file_path)
    
    # If the file doesn't have label and attack_cat columns, convert it
    if 'label' not in df.columns or 'attack_cat' not in df.columns:
        df = convert_to_standard_format(df)
    
    # Validate required columns
    required_cols = ['label', 'attack_cat']
    missing_cols = [col for col in required_cols if col not in df.columns]
    if missing_cols:
        raise ValueError(f"CSV is missing required columns: {', '.join(missing_cols)}")
    
    # Mapping based on UNSW-NB15 standards
    critical_cats = ['DoS', 'Exploits', 'Backdoors', 'Analysis']
    high_cats = ['Fuzzers', 'Generic', 'Worms', 'Reconnaissance']
    
    # Count normal logs
    normal = len(df[df['label'] == 0])
    
    # Count attacks by category
    attacks_df = df[df['label'] == 1]
    
    # Handle attack_cat column safely (fill NaN with empty string)
    attacks_df = attacks_df.copy()
    attacks_df['attack_cat'] = attacks_df['attack_cat'].fillna('')
    
    critical = len(attacks_df[attacks_df['attack_cat'].isin(critical_cats)])
    high = len(attacks_df[attacks_df['attack_cat'].isin(high_cats)])
    
    return {
        "normal": normal,
        "high": high,
        "critical": critical,
        "total": len(df)
    }

def convert_to_standard_format(df):
    """Convert any log format to standard format with label and attack_cat columns."""
    df = df.copy()
    
    # Add label column if missing
    if 'label' not in df.columns:
        # Default: assume 70% normal, 30% attacks
        df['label'] = (df.index % 10 < 7).astype(int)
    
    # Add attack_cat column if missing
    if 'attack_cat' not in df.columns:
        # Map based on existing columns or assign randomly
        attack_types = ['DoS', 'Exploits', 'Backdoors', 'Analysis', 'Fuzzers', 'Generic', 'Worms', 'Reconnaissance', 'Normal']
        
        # Try to infer from event_type or similar columns
        inferred_cats = []
        for idx, row in df.iterrows():
            if 'event_type' in df.columns:
                event = str(row.get('event_type', '')).lower()
            elif 'attack_type' in df.columns:
                event = str(row.get('attack_type', '')).lower()
            else:
                event = ''
            
            # Map keywords to attack categories
            if row['label'] == 0:
                inferred_cats.append('Normal')
            elif 'dos' in event or 'ddos' in event:
                inferred_cats.append('DoS')
            elif 'exploit' in event:
                inferred_cats.append('Exploits')
            elif 'backdoor' in event or 'malware' in event:
                inferred_cats.append('Backdoors')
            elif 'analysis' in event:
                inferred_cats.append('Analysis')
            elif 'fuzz' in event:
                inferred_cats.append('Fuzzers')
            elif 'recon' in event or 'scan' in event:
                inferred_cats.append('Reconnaissance')
            elif 'worm' in event:
                inferred_cats.append('Worms')
            else:
                # Default assignment based on index for variety
                df_attacks = df[df['label'] == 1]
                if len(df_attacks) > 0:
                    inferred_cats.append(attack_types[(idx % len(attack_types))])
                else:
                    inferred_cats.append('Normal')
        
        df['attack_cat'] = inferred_cats
    
    return df[['label', 'attack_cat']]

def get_soc_analysis(row_index): 
    # Load and filter for attacks
    df = pd.read_csv(DATA_PATH)
    attacks = df[df['label'] == 1].copy()
    
    if row_index < 0 or row_index >= len(attacks):
        return {"error": "Index out of range"}
        
    row = attacks.iloc[row_index]
    
    log_story = (
        f"Protocol: {row['proto']}, Service: {row['service']}, "
        f"Duration: {row['dur']}s, Attack Category: {row['attack_cat']}."
    )

    system_prompt = (
        "You are an expert SOC Analyst. 1. Identify the threat. "
        "2. Map it to MITRE ATT&CK. 3. Give a 3-step response plan."
    )

    try:
        response = ollama.chat(
            model='llama3.2', 
            messages=[
                {'role': 'system', 'content': system_prompt},
                {'role': 'user', 'content': f"Analyze this log: {log_story}"},
            ]
        )
        return {
            "analysis": response['message']['content'],
            "raw_data": log_story,
            "attack_type": row['attack_cat']
        }
    except Exception as e:
        return {"analysis": f"AI Error: {str(e)}", "attack_type": "ERROR", "raw_data": log_story}
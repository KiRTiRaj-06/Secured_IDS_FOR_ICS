"""Generic logical PLC inventory for the non-operational training plant.

These toy signals do not model a power-generation process or safety system.
All logical PLCs share one software outstation; index pairs are lab-local.
"""
ASSETS = (
    {'asset_id': 'PLC-T01', 'name': 'Storage tank', 'point': 'tank_level_pct',
     'unit': '%', 'value_index': 0, 'sequence_index': 1},
    {'asset_id': 'PLC-P01', 'name': 'Transfer pump', 'point': 'pump_activity_pct',
     'unit': '%', 'value_index': 2, 'sequence_index': 3},
    {'asset_id': 'PLC-R01', 'name': 'Utility reservoir', 'point': 'reservoir_level_pct',
     'unit': '%', 'value_index': 4, 'sequence_index': 5},
)
PRIMARY_ASSET = ASSETS[0]['asset_id']
ASSET_BY_ID = {item['asset_id']: item for item in ASSETS}

# Shared group 30 variation 6 double-precision points. A negative marker
# denotes an update in progress. Positive values contain UTC milliseconds.
SAMPLE_TIME_INDEX = 6
SESSION_INDEX = 7


def asset_id(event):
    identifier = event.get('asset_id')
    if identifier is None or identifier == '':
        return PRIMARY_ASSET
    return identifier if isinstance(identifier, str) else None


def stream_key(event):
    source = str(event.get('source') or 'unknown')
    identifier = asset_id(event)
    return source if identifier == PRIMARY_ASSET else source + ':' + identifier


def stage_key(stage, event):
    identifier = asset_id(event)
    return stage if identifier == PRIMARY_ASSET else stage + '-' + identifier


def training_signals(tick):
    """Slow, bounded toy cycles; percentages have no physical calibration."""
    phase = tick % 160
    triangle = phase if phase <= 80 else 160 - phase
    return {'PLC-P01': round(25 + triangle * .5, 2),
            'PLC-R01': round(70 - triangle * .35, 2)}

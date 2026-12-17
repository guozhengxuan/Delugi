"""Render the same repeat-aware figures as the local and remote executors."""
from .config import ROOT  # Make repository scripts importable from Fabric.
import campaign_plot


def render(summary, directory, *, endpoint='end_to_end', scale='auto'):
    return campaign_plot.render(summary, directory, endpoint=endpoint, scale=scale,
                                formats=('png', 'pdf', 'svg'), stem='latency-throughput-' + endpoint)

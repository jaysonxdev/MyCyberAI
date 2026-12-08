# Detecting scan bursts (synthetic study note)

This synthetic sample describes a toy detection rule for training. The numbers are invented for the exercise.

## A simple threshold rule

A threshold rule raises an alert when one source contacts more than 20 distinct ports within 60 seconds. Lowering the threshold finds more scan bursts but also raises the false positive rate.
A backup server that contacts many ports on purpose is a typical false positive.

## Evaluating a rule

Precision is the share of alerts that were real scan bursts. Recall is the share of real scan bursts that raised an alert.
A single run on synthetic data does not show how the rule behaves on a real network.

## Uncertainty

It is unclear whether a threshold of 20 ports suits every network. Operators might need to tune it for their own traffic.
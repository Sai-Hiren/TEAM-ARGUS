# ARGUS Health Score

The score runs from 0 (worst) to 100 (best). It is the share of the worst-case risk that the estate does not have.

Formula:
  score = 100 x (1 - penalty / max_penalty)

Penalty per finding, by severity:
  critical = 10
  high     = 5
  medium   = 2
  low      = 1
  info     = 0

max_penalty = number of certificates x 10
(the worst case is every certificate having one critical finding).

The score is clamped between 0 and 100 and rounded to a whole number.

Example (25 certificates, 17 findings):
  2 critical (20) + 7 high (35) + 5 medium (10) + 3 low (3) = 68
  score = 100 x (1 - 68/250) = 73
  After fixing the 2 expired certificates: penalty 41, score = 84

Why this way: it is deterministic, explainable, and fixing one certificate visibly raises the score.
The LLM never calculates or changes the score. Code does.
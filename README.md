# HackSmarter: Hunter

## Overview

The user is presented with a website login form that also has a `Forgot Password?` link and is tasked with determining which user in the provided usernames list is real.

## Attack

When the user fills in credentials and submits them, the site does not give any kind of feedback that will help determine if the user exists or if the credentials are correct. There is nothing that can be used on the `Login` page.

![login page](./media/login_page.png)

The `Forgot Password?` page states `Enter your username. We will send a reset link to the associated email.`. This small bit of information can be used to help determine the username. If the username is valid, the backend will have to generate a random password and send an email, meaning a valid username will have a larger round-trip time than invalid usernames.

![reset password page](./media/reset_page.png)

### "Traditional" Method

An attacker can capture a password reset request in BurpSuite, send it to `Intruder` and have BurpSuite brute force the usernames list. The attacker can then sort the results by time (from longest to shortest) and take the longest round-trip username as the answer.

### Custom Method

This repository has a Python3 script named [hunter.py](./hunter.py) that will brute-force the usernames and attempt to determine the real username based on average request duration.

To help mitigate false positives, the program takes the average time of each username based on the number of iterations performed. The user can specify the number of iterations via the `--iterations` argument.

```bash
# display the arguments and help info for the program
python3 hunter.py --help
```

```bash
# run the script against the target IP and Port, iterating through
# the wordlist 5 times and using BurpSuite as the proxy to capture
# all requests.
python3 hunter.py $TARGET $PORT --iterations 5 --proxy
```

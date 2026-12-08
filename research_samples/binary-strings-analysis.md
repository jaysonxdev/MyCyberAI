# Reading printable text in a binary (synthetic study note)

This synthetic sample describes the strings technique for training. The file named here is fictional.

## What strings does

The strings tool prints sequences of printable characters found in a file. By default a sequence needs at least 4 characters to be printed.
The tool only reads bytes. It never runs the file.

## Reading the result

A readable name inside a binary is a clue and not proof of what a program did. A program can contain a file name without ever opening that file.
Analysts should record which section of the file a string came from.
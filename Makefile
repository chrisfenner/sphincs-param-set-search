search: main.c search.c gamma.c
	gcc -g -O3 -o search main.c search.c gamma.c -lm

tester: tester.c search.c gamma.c
	gcc -g -O3 -o tester tester.c gamma.c -lm

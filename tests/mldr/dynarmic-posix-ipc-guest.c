/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "line %d: %s (errno %d)\n", __LINE__, #condition, errno); \
		return 1; \
	} \
} while (0)

static int check_semaphore(const char* name)
{
	sem_unlink(name);
	CHECK(sem_open(name, 0) == SEM_FAILED && errno == ENOENT);
	sem_t* first = sem_open(name, O_CREAT | O_EXCL, 0600, 1);
	CHECK(first != SEM_FAILED);
	CHECK(sem_open(name, O_CREAT | O_EXCL, 0600, 1) == SEM_FAILED && errno == EEXIST);
	CHECK(sem_wait(first) == 0);
	CHECK(sem_trywait(first) == -1 && errno == EAGAIN);
	sem_t* second = sem_open(name, 0);
	CHECK(second != SEM_FAILED);
	CHECK(sem_post(second) == 0);
	CHECK(sem_trywait(first) == 0);
	CHECK(sem_close(first) == 0);
	CHECK(sem_unlink(name) == 0);
	CHECK(sem_unlink(name) == -1 && errno == ENOENT);
	return 0;
}

static int check_shared_memory(const char* name)
{
	const size_t size = 0x4000;
	shm_unlink(name);
	CHECK(shm_open(name, O_RDWR) == -1 && errno == ENOENT);
	int file = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	CHECK(file >= 0);
	CHECK(ftruncate(file, size) == 0);
	char* first = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
	CHECK(first != MAP_FAILED);
	int again = shm_open(name, O_RDONLY);
	CHECK(again >= 0);
	const char* second = mmap(NULL, size, PROT_READ, MAP_SHARED, again, 0);
	CHECK(second != MAP_FAILED);
	strcpy(first, "shared");
	CHECK(strcmp(second, "shared") == 0);
	CHECK(shm_unlink(name) == 0);
	CHECK(shm_unlink(name) == -1 && errno == ENOENT);
	return 0;
}

int main(void)
{
	char name[32];
	snprintf(name, sizeof(name), "arm64-ipc-%d", (int)getpid());
	return check_semaphore(name) || check_shared_memory(name);
}

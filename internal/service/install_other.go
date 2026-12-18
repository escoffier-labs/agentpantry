//go:build !windows

package service

import "errors"

var errNotWindows = errors.New("scheduled tasks are only available on Windows")

// NewTaskScheduler is only available on Windows.
func NewTaskScheduler() (TaskScheduler, error) { return TaskScheduler{}, errNotWindows }

// CurrentTaskUser is only available on Windows.
func CurrentTaskUser() (account, sid string, err error) { return "", "", errNotWindows }

// Copyright (c) 2024-2026 Tencent Zhuque Lab. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Requirement: Any integration or derivative work must explicitly attribute
// Tencent Zhuque Lab (https://github.com/Tencent/AI-Infra-Guard) in its
// documentation or user interface, as detailed in the NOTICE file.

package websocket

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestKnowledgeListPaginationOverflowDoesNotPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	router.GET("/fingerprints", HandleListFingerprints)
	router.GET("/vulnerabilities", HandleListVulnerabilities())
	router.GET("/evaluations", HandleListEvaluations)

	overflowPage := strconv.Itoa(math.MaxInt)
	paths := []string{
		"/fingerprints?page=" + overflowPage + "&size=20",
		"/vulnerabilities?page=" + overflowPage + "&size=20",
		"/evaluations?page=" + overflowPage + "&size=20",
		// end = start+size can also wrap even when start itself stays positive
		"/fingerprints?page=461168601842738791&size=20",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()

			require.NotPanics(t, func() {
				router.ServeHTTP(rec, req)
			})
			require.Equal(t, http.StatusOK, rec.Code)

			var body map[string]interface{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, float64(0), body["status"])

			data, ok := body["data"].(map[string]interface{})
			require.True(t, ok)
			if data["items"] == nil {
				return
			}
			items, ok := data["items"].([]interface{})
			require.True(t, ok)
			require.Empty(t, items)
		})
	}
}

func TestKnowledgeListPaginationStillReturnsFirstPage(t *testing.T) {
	gin.SetMode(gin.TestMode)

	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir("../.."))
	t.Cleanup(func() {
		_ = os.Chdir(wd)
	})

	router := gin.New()
	router.GET("/fingerprints", HandleListFingerprints)

	req := httptest.NewRequest(http.MethodGet, "/fingerprints?page=1&size=1", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, float64(0), body["status"])

	data, ok := body["data"].(map[string]interface{})
	require.True(t, ok)
	total, ok := data["total"].(float64)
	require.True(t, ok)
	require.Greater(t, total, float64(0))
	items, ok := data["items"].([]interface{})
	require.True(t, ok)
	require.Len(t, items, 1)
}

func TestKnowledgePageBounds(t *testing.T) {
	start, end := knowledgePageBounds(1, 20, 50)
	require.Equal(t, 0, start)
	require.Equal(t, 20, end)

	start, end = knowledgePageBounds(3, 20, 50)
	require.Equal(t, 40, start)
	require.Equal(t, 50, end)

	start, end = knowledgePageBounds(4, 20, 50)
	require.Equal(t, 50, start)
	require.Equal(t, 50, end)

	start, end = knowledgePageBounds(math.MaxInt, 20, 50)
	require.Equal(t, 50, start)
	require.Equal(t, 50, end)

	start, end = knowledgePageBounds(461168601842738791, 20, 50)
	require.Equal(t, 50, start)
	require.Equal(t, 50, end)

	start, end = knowledgePageBounds(0, 0, 5)
	require.Equal(t, 0, start)
	require.Equal(t, 5, end)
}

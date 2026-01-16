package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/spf13/cobra"
	"google.golang.org/api/option"
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

type apiClient struct {
	baseURL string
	apiKey  string
	tenant  string
	http    *http.Client
}

type hashResponse struct {
	Hash string `json:"hash"`
}

type refDetail struct {
	Name string `json:"name"`
	Head string `json:"head"`
}

type commit struct {
	Parent    *string `json:"parent,omitempty"`
	Object    string  `json:"object"`
	Author    string  `json:"author"`
	Message   string  `json:"message"`
	Timestamp string  `json:"timestamp"`
}

type commitEnvelope struct {
	Ref          string `json:"ref"`
	Commit       string `json:"commit"`
	Signature    string `json:"signature"`
	PublicKey    string `json:"public_key"`
	Alg          string `json:"alg,omitempty"`
	PublicKeyPem string `json:"public_key_pem,omitempty"`
}

type proposalSummary struct {
	ID         string `json:"id"`
	RefName    string `json:"ref_name"`
	CommitHash string `json:"commit_hash"`
	Author     string `json:"author"`
	CreatedAt  string `json:"created_at"`
	Status     string `json:"status"`
}

func main() {
	var serverURL string
	var apiKey string
	var tenant string

	rootCmd := &cobra.Command{
		Use:   "confctl",
		Short: "Secure config versioning CLI",
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "http://127.0.0.1:8080", "API server URL")
	rootCmd.PersistentFlags().StringVar(&apiKey, "api-key", "", "API key (for RBAC-protected endpoints)")
	rootCmd.PersistentFlags().StringVar(&tenant, "tenant", "", "Tenant name")

	client := &apiClient{
		baseURL: serverURL,
		apiKey:  apiKey,
		tenant:  tenant,
		http:    &http.Client{Timeout: 30 * time.Second},
	}

	rootCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		client.baseURL = serverURL
		client.apiKey = apiKey
		client.tenant = tenant
	}

	rootCmd.AddCommand(newPushCmd(client))
	rootCmd.AddCommand(newPullCmd(client))
	rootCmd.AddCommand(newLogCmd(client))
	rootCmd.AddCommand(newKeygenCmd())
	rootCmd.AddCommand(newAuditCmd(client))
	rootCmd.AddCommand(newDiffCmd(client))
	rootCmd.AddCommand(newRollbackCmd(client))
	rootCmd.AddCommand(newProposeCmd(client))
	rootCmd.AddCommand(newApproveCmd(client))

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newPushCmd(client *apiClient) *cobra.Command {
	var filePath string
	var refName string
	var keyPath string
	var kmsKey string
	var kmsCred string
	var author string
	var message string

	cmd := &cobra.Command{
		Use:   "push",
		Short: "Push a new signed config version",
		RunE: func(cmd *cobra.Command, args []string) error {
			if filePath == "" {
				return errors.New("--file is required")
			}
			if keyPath == "" && kmsKey == "" {
				return errors.New("--key or --kms-key is required")
			}
			if refName == "" {
				refName = "dev"
			}
			if author == "" {
				author = defaultAuthor()
			}
			if message == "" {
				message = "update"
			}

			payload, err := os.ReadFile(filePath)
			if err != nil {
				return err
			}

			objHash, err := client.createObject(payload)
			if err != nil {
				return err
			}

			ref, err := client.getRef(refName)
			if err != nil {
				return err
			}

			var parent *string
			if ref.Head != "" && ref.Head != zeroHash {
				parent = &ref.Head
			}

			commitPayload := commit{
				Parent:    parent,
				Object:    objHash,
				Author:    author,
				Message:   message,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			}

			commitBytes, err := json.Marshal(commitPayload)
			if err != nil {
				return err
			}

			envelope, err := buildEnvelope(refName, commitBytes, keyPath, kmsKey, kmsCred)
			if err != nil {
				return err
			}

			commitHash, err := client.createCommit(envelope)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "pushed commit %s\n", commitHash)
			return nil
		},
	}

	cmd.Flags().StringVar(&filePath, "file", "", "Path to config file")
	cmd.Flags().StringVar(&refName, "ref", "dev", "Ref name")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to base64-encoded Ed25519 private key")
	cmd.Flags().StringVar(&kmsKey, "kms-key", "", "GCP KMS key resource name for signing")
	cmd.Flags().StringVar(&kmsCred, "kms-cred", "", "Path to GCP service account JSON")
	cmd.Flags().StringVar(&author, "author", "", "Author name")
	cmd.Flags().StringVar(&message, "message", "", "Commit message")

	return cmd
}

func newPullCmd(client *apiClient) *cobra.Command {
	var refName string
	var outPath string

	cmd := &cobra.Command{
		Use:   "pull",
		Short: "Pull the latest config version",
		RunE: func(cmd *cobra.Command, args []string) error {
			if refName == "" {
				refName = "dev"
			}

			ref, err := client.getRef(refName)
			if err != nil {
				return err
			}
			if ref.Head == "" || ref.Head == zeroHash {
				return errors.New("ref is empty")
			}

			commitBytes, err := client.getCommit(ref.Head)
			if err != nil {
				return err
			}

			var commitPayload commit
			if err := json.Unmarshal(commitBytes, &commitPayload); err != nil {
				return err
			}

			objBytes, err := client.getObject(commitPayload.Object)
			if err != nil {
				return err
			}

			if outPath == "" {
				_, err = cmd.OutOrStdout().Write(objBytes)
				if err == nil {
					_, err = cmd.OutOrStdout().Write([]byte("\n"))
				}
				return err
			}

			return os.WriteFile(outPath, objBytes, 0o600)
		},
	}

	cmd.Flags().StringVar(&refName, "ref", "dev", "Ref name")
	cmd.Flags().StringVar(&outPath, "out", "", "Write output to file")

	return cmd
}

func newLogCmd(client *apiClient) *cobra.Command {
	var refName string
	var limit int

	cmd := &cobra.Command{
		Use:   "log",
		Short: "Show config version history",
		RunE: func(cmd *cobra.Command, args []string) error {
			if refName == "" {
				refName = "dev"
			}
			if limit <= 0 {
				limit = 20
			}

			ref, err := client.getRef(refName)
			if err != nil {
				return err
			}
			if ref.Head == "" || ref.Head == zeroHash {
				fmt.Fprintln(cmd.OutOrStdout(), "empty")
				return nil
			}

			head := ref.Head
			for i := 0; i < limit && head != "" && head != zeroHash; i++ {
				commitBytes, err := client.getCommit(head)
				if err != nil {
					return err
				}
				var payload commit
				if err := json.Unmarshal(commitBytes, &payload); err != nil {
					return err
				}

				fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n", head, payload.Author, payload.Message)
				if payload.Parent == nil {
					break
				}
				head = *payload.Parent
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&refName, "ref", "dev", "Ref name")
	cmd.Flags().IntVar(&limit, "limit", 20, "Max commits to show")

	return cmd
}

func newKeygenCmd() *cobra.Command {
	var outPath string
	var pubOutPath string
	var force bool

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 keypair",
		RunE: func(cmd *cobra.Command, args []string) error {
			if outPath == "" {
				outPath = "scvs.key"
			}
			if pubOutPath == "" {
				pubOutPath = "scvs.pub"
			}
			if !force {
				if _, err := os.Stat(outPath); err == nil {
					return fmt.Errorf("file exists: %s (use --force to overwrite)", outPath)
				}
				if _, err := os.Stat(pubOutPath); err == nil {
					return fmt.Errorf("file exists: %s (use --force to overwrite)", pubOutPath)
				}
			}

			publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}

			privEncoded := base64.StdEncoding.EncodeToString(privateKey)
			pubEncoded := base64.StdEncoding.EncodeToString(publicKey)

			if err := os.WriteFile(outPath, []byte(privEncoded+"\n"), 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(pubOutPath, []byte(pubEncoded+"\n"), 0o644); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s and %s\n", outPath, pubOutPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&outPath, "out", "", "Path to write base64 private key")
	cmd.Flags().StringVar(&pubOutPath, "pub-out", "", "Path to write base64 public key")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing files")

	return cmd
}

func newAuditCmd(client *apiClient) *cobra.Command {
	var limit int
	var refFilter string
	var authorFilter string
	var outPath string
	var format string
	var startTime string
	var endTime string
	var page int
	var pageSize int

	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Show audit log events",
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit <= 0 {
				limit = 50
			}
			if page < 1 {
				page = 1
			}
			if pageSize < 0 {
				pageSize = 0
			}
			if pageSize > 0 {
				needed := page * pageSize
				if limit < needed {
					limit = needed
				}
			}
			events, err := client.getAudit(limit, refFilter, authorFilter)
			if err != nil {
				return err
			}
			events, err = filterAuditEvents(events, startTime, endTime)
			if err != nil {
				return err
			}
			events = paginateAuditEvents(events, page, pageSize)
			if len(events) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "empty")
				return nil
			}
			if format == "csv" {
				var out io.Writer = cmd.OutOrStdout()
				if outPath != "" {
					file, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
					if err != nil {
						return err
					}
					defer file.Close()
					out = file
				}
				writer := csv.NewWriter(out)
				header := []string{"timestamp", "action", "reference", "commit", "object", "author", "public_key", "proposal"}
				if err := writer.Write(header); err != nil {
					return err
				}
				for _, event := range events {
					row := []string{
						auditValue(event, "timestamp"),
						auditValue(event, "action"),
						auditValue(event, "reference"),
						auditValue(event, "commit"),
						auditValue(event, "object"),
						auditValue(event, "author"),
						auditValue(event, "public_key"),
						auditValue(event, "proposal"),
					}
					if err := writer.Write(row); err != nil {
						return err
					}
				}
				writer.Flush()
				return writer.Error()
			}

			lines := make([]string, 0, len(events))
			for _, event := range events {
				line, err := json.Marshal(event)
				if err != nil {
					return err
				}
				lines = append(lines, string(line))
			}

			if outPath != "" {
				return os.WriteFile(outPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
			}

			for _, line := range lines {
				fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			return nil
		},
	}

	cmd.Flags().IntVar(&limit, "limit", 50, "Max events to show")
	cmd.Flags().StringVar(&refFilter, "ref", "", "Filter by ref name")
	cmd.Flags().StringVar(&authorFilter, "author", "", "Filter by author")
	cmd.Flags().StringVar(&startTime, "start", "", "Filter by start time (RFC3339)")
	cmd.Flags().StringVar(&endTime, "end", "", "Filter by end time (RFC3339)")
	cmd.Flags().IntVar(&page, "page", 1, "Page number (1-based)")
	cmd.Flags().IntVar(&pageSize, "page-size", 0, "Page size (0 = disabled)")
	cmd.Flags().StringVar(&outPath, "out", "", "Write audit output to file (JSONL/CSV)")
	cmd.Flags().StringVar(&format, "format", "jsonl", "Output format: jsonl or csv")

	return cmd
}

func auditValue(event map[string]any, key string) string {
	value, ok := event[key]
	if !ok || value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	default:
		bytes, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(bytes)
	}
}

func filterAuditEvents(events []map[string]any, start string, end string) ([]map[string]any, error) {
	if start == "" && end == "" {
		return events, nil
	}

	var startTime *time.Time
	var endTime *time.Time
	if start != "" {
		parsed, err := time.Parse(time.RFC3339Nano, start)
		if err != nil {
			return nil, fmt.Errorf("invalid --start time: %w", err)
		}
		startTime = &parsed
	}
	if end != "" {
		parsed, err := time.Parse(time.RFC3339Nano, end)
		if err != nil {
			return nil, fmt.Errorf("invalid --end time: %w", err)
		}
		endTime = &parsed
	}

	filtered := make([]map[string]any, 0, len(events))
	for _, event := range events {
		timestamp := auditValue(event, "timestamp")
		if timestamp == "" {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, timestamp)
		if err != nil {
			continue
		}
		if startTime != nil && ts.Before(*startTime) {
			continue
		}
		if endTime != nil && ts.After(*endTime) {
			continue
		}
		filtered = append(filtered, event)
	}

	return filtered, nil
}

func paginateAuditEvents(events []map[string]any, page int, pageSize int) []map[string]any {
	if pageSize <= 0 {
		return events
	}
	if page < 1 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start >= len(events) {
		return []map[string]any{}
	}
	end := start + pageSize
	if end > len(events) {
		end = len(events)
	}
	return events[start:end]
}

func newDiffCmd(client *apiClient) *cobra.Command {
	var from string
	var to string

	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Show diff between two targets",
		RunE: func(cmd *cobra.Command, args []string) error {
			if from == "" || to == "" {
				return errors.New("--from and --to are required")
			}
			payload, err := client.getDiff(from, to)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), payload.Diff)
			return nil
		},
	}

	cmd.Flags().StringVar(&from, "from", "", "Source target (ref:dev, commit:<hash>, object:<hash>)")
	cmd.Flags().StringVar(&to, "to", "", "Destination target (ref:staging, commit:<hash>, object:<hash>)")

	return cmd
}

func newRollbackCmd(client *apiClient) *cobra.Command {
	var refName string
	var target string
	var keyPath string
	var kmsKey string
	var kmsCred string
	var author string
	var message string

	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Rollback a ref to a previous target",
		RunE: func(cmd *cobra.Command, args []string) error {
			if refName == "" {
				refName = "dev"
			}
			if target == "" {
				return errors.New("--to is required")
			}
			if keyPath == "" && kmsKey == "" {
				return errors.New("--key or --kms-key is required")
			}
			if author == "" {
				author = defaultAuthor()
			}
			if message == "" {
				message = "rollback to " + target
			}
			if !(strings.HasPrefix(target, "ref:") || strings.HasPrefix(target, "commit:") || strings.HasPrefix(target, "object:")) {
				return errors.New("--to must be prefixed with ref:, commit:, or object:")
			}

			objHash, err := client.resolveTargetObject(target)
			if err != nil {
				return err
			}

			ref, err := client.getRef(refName)
			if err != nil {
				return err
			}

			var parent *string
			if ref.Head != "" && ref.Head != zeroHash {
				parent = &ref.Head
			}

			commitPayload := commit{
				Parent:    parent,
				Object:    objHash,
				Author:    author,
				Message:   message,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			}

			commitBytes, err := json.Marshal(commitPayload)
			if err != nil {
				return err
			}

			envelope, err := buildEnvelope(refName, commitBytes, keyPath, kmsKey, kmsCred)
			if err != nil {
				return err
			}

			commitHash, err := client.createCommit(envelope)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "rollback commit %s\n", commitHash)
			return nil
		},
	}

	cmd.Flags().StringVar(&refName, "ref", "dev", "Ref name")
	cmd.Flags().StringVar(&target, "to", "", "Target (ref:<name>, commit:<hash>, object:<hash>)")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to base64-encoded Ed25519 private key")
	cmd.Flags().StringVar(&kmsKey, "kms-key", "", "GCP KMS key resource name for signing")
	cmd.Flags().StringVar(&kmsCred, "kms-cred", "", "Path to GCP service account JSON")
	cmd.Flags().StringVar(&author, "author", "", "Author name")
	cmd.Flags().StringVar(&message, "message", "", "Commit message")

	return cmd
}

func newProposeCmd(client *apiClient) *cobra.Command {
	var filePath string
	var refName string
	var keyPath string
	var kmsKey string
	var kmsCred string
	var author string
	var message string

	cmd := &cobra.Command{
		Use:   "propose",
		Short: "Create a proposal for a protected ref",
		RunE: func(cmd *cobra.Command, args []string) error {
			if filePath == "" {
				return errors.New("--file is required")
			}
			if keyPath == "" && kmsKey == "" {
				return errors.New("--key or --kms-key is required")
			}
			if refName == "" {
				refName = "prod"
			}
			if author == "" {
				author = defaultAuthor()
			}
			if message == "" {
				message = "proposal"
			}

			payload, err := os.ReadFile(filePath)
			if err != nil {
				return err
			}

			objHash, err := client.createObject(payload)
			if err != nil {
				return err
			}

			ref, err := client.getRef(refName)
			if err != nil {
				return err
			}

			var parent *string
			if ref.Head != "" && ref.Head != zeroHash {
				parent = &ref.Head
			}

			commitPayload := commit{
				Parent:    parent,
				Object:    objHash,
				Author:    author,
				Message:   message,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			}

			commitBytes, err := json.Marshal(commitPayload)
			if err != nil {
				return err
			}

			envelope, err := buildEnvelope(refName, commitBytes, keyPath, kmsKey, kmsCred)
			if err != nil {
				return err
			}

			proposal, err := client.createProposal(envelope)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "proposal %s (%s)\n", proposal.ID, proposal.Status)
			return nil
		},
	}

	cmd.Flags().StringVar(&filePath, "file", "", "Path to config file")
	cmd.Flags().StringVar(&refName, "ref", "prod", "Ref name")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to base64-encoded Ed25519 private key")
	cmd.Flags().StringVar(&kmsKey, "kms-key", "", "GCP KMS key resource name for signing")
	cmd.Flags().StringVar(&kmsCred, "kms-cred", "", "Path to GCP service account JSON")
	cmd.Flags().StringVar(&author, "author", "", "Author name")
	cmd.Flags().StringVar(&message, "message", "", "Proposal message")

	return cmd
}

func newApproveCmd(client *apiClient) *cobra.Command {
	var proposalID string

	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Approve a proposal",
		RunE: func(cmd *cobra.Command, args []string) error {
			if proposalID == "" {
				return errors.New("--id is required")
			}
			resp, err := client.approveProposal(proposalID)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "approved commit %s\n", resp.Hash)
			return nil
		},
	}

	cmd.Flags().StringVar(&proposalID, "id", "", "Proposal ID")

	return cmd
}

func (c *apiClient) createObject(data []byte) (string, error) {
	resp, err := c.doRequest("POST", c.baseURL+"/api/v1/objects", "application/octet-stream", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", readError(resp.Body)
	}
	var payload hashResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.Hash, nil
}

func (c *apiClient) getRef(name string) (refDetail, error) {
	resp, err := c.doRequest("GET", c.baseURL+"/api/v1/refs/"+name, "", nil)
	if err != nil {
		return refDetail{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return refDetail{}, readError(resp.Body)
	}
	var payload refDetail
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return refDetail{}, err
	}
	return payload, nil
}

func (c *apiClient) createCommit(envelope commitEnvelope) (string, error) {
	data, err := json.Marshal(envelope)
	if err != nil {
		return "", err
	}
	resp, err := c.doRequest("POST", c.baseURL+"/api/v1/commits", "application/json", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", readError(resp.Body)
	}
	var payload hashResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.Hash, nil
}

func (c *apiClient) getCommit(hash string) ([]byte, error) {
	resp, err := c.doRequest("GET", c.baseURL+"/api/v1/commits/"+hash, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, readError(resp.Body)
	}
	return io.ReadAll(resp.Body)
}

func (c *apiClient) getObject(hash string) ([]byte, error) {
	resp, err := c.doRequest("GET", c.baseURL+"/api/v1/objects/"+hash, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, readError(resp.Body)
	}
	return io.ReadAll(resp.Body)
}

func (c *apiClient) getAudit(limit int, refFilter string, authorFilter string) ([]map[string]any, error) {
	url := fmt.Sprintf("%s/api/v1/audit?limit=%d", c.baseURL, limit)
	if refFilter != "" {
		url += "&ref=" + refFilter
	}
	if authorFilter != "" {
		url += "&author=" + authorFilter
	}
	resp, err := c.doRequest("GET", url, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, readError(resp.Body)
	}
	var payload []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload, nil
}

type diffResponse struct {
	From string `json:"from"`
	To   string `json:"to"`
	Diff string `json:"diff"`
}

func (c *apiClient) getDiff(from string, to string) (diffResponse, error) {
	endpoint, err := url.Parse(c.baseURL + "/api/v1/diff")
	if err != nil {
		return diffResponse{}, err
	}
	query := endpoint.Query()
	query.Set("from", from)
	query.Set("to", to)
	endpoint.RawQuery = query.Encode()
	resp, err := c.doRequest("GET", endpoint.String(), "", nil)
	if err != nil {
		return diffResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return diffResponse{}, readError(resp.Body)
	}
	var payload diffResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return diffResponse{}, err
	}
	return payload, nil
}

func (c *apiClient) createProposal(envelope commitEnvelope) (proposalSummary, error) {
	data, err := json.Marshal(envelope)
	if err != nil {
		return proposalSummary{}, err
	}
	resp, err := c.doRequest("POST", c.baseURL+"/api/v1/proposals", "application/json", bytes.NewReader(data))
	if err != nil {
		return proposalSummary{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return proposalSummary{}, readError(resp.Body)
	}
	var payload proposalSummary
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return proposalSummary{}, err
	}
	return payload, nil
}

func (c *apiClient) approveProposal(id string) (hashResponse, error) {
	resp, err := c.doRequest("POST", c.baseURL+"/api/v1/proposals/"+id+"/approve", "", nil)
	if err != nil {
		return hashResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return hashResponse{}, readError(resp.Body)
	}
	var payload hashResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return hashResponse{}, err
	}
	return payload, nil
}

func (c *apiClient) resolveTargetObject(target string) (string, error) {
	if strings.HasPrefix(target, "ref:") {
		name := strings.TrimPrefix(target, "ref:")
		ref, err := c.getRef(name)
		if err != nil {
			return "", err
		}
		if ref.Head == "" || ref.Head == zeroHash {
			return "", errors.New("ref is empty")
		}
		commitBytes, err := c.getCommit(ref.Head)
		if err != nil {
			return "", err
		}
		var payload commit
		if err := json.Unmarshal(commitBytes, &payload); err != nil {
			return "", err
		}
		return payload.Object, nil
	}
	if strings.HasPrefix(target, "commit:") {
		hash := strings.TrimPrefix(target, "commit:")
		commitBytes, err := c.getCommit(hash)
		if err != nil {
			return "", err
		}
		var payload commit
		if err := json.Unmarshal(commitBytes, &payload); err != nil {
			return "", err
		}
		return payload.Object, nil
	}
	if strings.HasPrefix(target, "object:") {
		hash := strings.TrimPrefix(target, "object:")
		if _, err := c.getObject(hash); err != nil {
			return "", err
		}
		return hash, nil
	}
	return "", errors.New("unsupported target")
}

func (c *apiClient) doRequest(method string, url string, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if c.tenant != "" {
		req.Header.Set("X-Tenant", c.tenant)
	}
	return c.http.Do(req)
}

func readError(reader io.Reader) error {
	data, _ := io.ReadAll(reader)
	msg := strings.TrimSpace(string(data))
	if msg == "" {
		return errors.New("request failed")
	}
	return errors.New(msg)
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, err
	}
	if len(decoded) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(decoded), nil
	}
	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	return nil, fmt.Errorf("unexpected key length: %d", len(decoded))
}

func buildEnvelope(refName string, commitBytes []byte, keyPath string, kmsKey string, kmsCred string) (commitEnvelope, error) {
	if kmsKey != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sig, pubKeyPem, err := signWithKMS(ctx, kmsKey, kmsCred, commitBytes)
		if err != nil {
			return commitEnvelope{}, err
		}
		return commitEnvelope{
			Ref:          refName,
			Commit:       base64.StdEncoding.EncodeToString(commitBytes),
			Signature:    base64.StdEncoding.EncodeToString(sig),
			PublicKeyPem: pubKeyPem,
			Alg:          "ecdsa-p256",
		}, nil
	}

	privateKey, err := loadPrivateKey(keyPath)
	if err != nil {
		return commitEnvelope{}, err
	}
	if len(privateKey) == 0 {
		return commitEnvelope{}, errors.New("invalid private key")
	}

	signature := ed25519.Sign(privateKey, commitBytes)
	publicKey := privateKey.Public().(ed25519.PublicKey)

	return commitEnvelope{
		Ref:       refName,
		Commit:    base64.StdEncoding.EncodeToString(commitBytes),
		Signature: base64.StdEncoding.EncodeToString(signature),
		PublicKey: base64.StdEncoding.EncodeToString(publicKey),
		Alg:       "ed25519",
	}, nil
}

func signWithKMS(ctx context.Context, kmsKey string, credPath string, commitBytes []byte) ([]byte, string, error) {
	opts := []option.ClientOption{}
	if credPath != "" {
		opts = append(opts, option.WithCredentialsFile(credPath))
	}
	client, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, "", err
	}
	defer client.Close()

	pubResp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: kmsKey})
	if err != nil {
		return nil, "", err
	}

	hash := sha256.Sum256(commitBytes)
	signResp, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name: kmsKey,
		Digest: &kmspb.Digest{
			Digest: &kmspb.Digest_Sha256{Sha256: hash[:]},
		},
	})
	if err != nil {
		return nil, "", err
	}

	return signResp.Signature, pubResp.Pem, nil
}

func defaultAuthor() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return current.Username
	}
	if name := os.Getenv("USERNAME"); name != "" {
		return name
	}
	return "unknown"
}

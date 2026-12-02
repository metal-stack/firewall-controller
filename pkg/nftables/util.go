package nftables

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

const (
	// nftablesCommentMaxLength is the maximum comment length nftables accepts,
	// otherwise the whole ruleset is rejected with "comment too long".
	nftablesCommentMaxLength = 128

	// truncatedCommentSuffix marks a comment that was shortened to fit the length limit.
	truncatedCommentSuffix = "..."
)

func uniqueSorted(elements []string) []string {
	t := map[string]bool{}
	for _, e := range elements {
		t[e] = true
	}
	rules := []string{}
	for k := range t {
		rules = append(rules, k)
	}
	sort.Strings(rules)
	return rules
}

func splitRules(rawRules []string) []string {
	rules := []string{}
	for _, r := range rawRules { // split multiline log\naccept rules for pretty nftables file formatting
		rules = append(rules, strings.Split(r, "\n")...)
	}
	return rules
}

func equal(source, target string) bool {
	sourceChecksum, err := checksum(source)
	if err != nil {
		return false
	}

	targetChecksum, err := checksum(target)
	if err != nil {
		return false
	}

	return sourceChecksum == targetChecksum
}

func checksum(file string) (string, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}

	slices := strings.Split(string(content), "\n")
	sort.Strings(slices)

	h := sha256.New()
	_, err = h.Write([]byte(strings.Join(slices, "\n")))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// truncateComment ensures that the comment does not exceed the maximum length nftables accepts.
// Comments are built from ASCII only, so truncating by byte length is fine.
func truncateComment(comment string) string {
	if len(comment) <= nftablesCommentMaxLength {
		return comment
	}

	return comment[:nftablesCommentMaxLength-len(truncatedCommentSuffix)] + truncatedCommentSuffix
}

func assembleDestinationPortRule(common []string, protocol string, ports []string, logAcceptedConnections bool, comment string) string {
	logRule := ""
	rule := ""
	parts := common
	parts = append(parts, fmt.Sprintf("%s dport { %s }", protocol, strings.Join(ports, ", ")))
	if logAcceptedConnections {
		logParts := append(parts, "log prefix \"nftables-firewall-accepted: \" limit rate 10/second")
		logRule = strings.Join(logParts, " ")
	}
	parts = append(parts, "counter", "accept")
	if comment != "" {
		parts = append(parts, "comment", fmt.Sprintf(`"%s"`, truncateComment(comment)))
	}
	rule = strings.Join(parts, " ")
	if logRule != "" {
		rule = logRule + "\n" + rule
	}
	return rule
}

func proto(p *corev1.Protocol) string {
	proto := "tcp"
	if p != nil {
		proto = strings.ToLower(string(*p))
	}
	return proto
}

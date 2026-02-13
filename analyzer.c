// analyzer.c
// Static Assembly Performance & Optimization Analyzer (x86-64 AT&T-ish)
// Build:  make
// Run:    ./analyzer samples/loop.s
// JSON:   ./analyzer --json samples/loop.s
//
// Features:
// - Instruction counts + simple cycle estimate
// - Instruction mix breakdown
// - Basic block + loop heuristic detection (backward jcc/jmp to earlier label)
// - Optimization suggestions: redundant mov chain, push+pop no-op, simple dependency risk
//
// Notes:
// - Not a full assembler parser; it's robust enough for compiler-generated .s.
// - Ignores directives (.text, .globl), labels, empty lines, and '#' comments.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#define MAX_LABELS 2048
#define MAX_LINE   1024
#define MAX_TOK    128
#define MAX_SUGG   4096

typedef enum {
    CAT_ARITH,
    CAT_MEM,
    CAT_CONTROL,
    CAT_STACK,
    CAT_OTHER,
    CAT_COUNT
} Category;

static const char* cat_name(Category c) {
    switch (c) {
        case CAT_ARITH:   return "Arithmetic";
        case CAT_MEM:     return "Memory";
        case CAT_CONTROL: return "Control";
        case CAT_STACK:   return "Stack";
        case CAT_OTHER:   return "Other";
        default:          return "Unknown";
    }
}

typedef enum {
    OP_ADD, OP_SUB, OP_MUL, OP_DIV,
    OP_MOV, OP_LEA,
    OP_PUSH, OP_POP,
    OP_RET,
    OP_JMP, OP_JCC, OP_CALL,
    OP_OTHER,
    OP_COUNT
} Op;

static const char* op_name(Op op) {
    switch (op) {
        case OP_ADD:  return "ADD";
        case OP_SUB:  return "SUB";
        case OP_MUL:  return "MUL";
        case OP_DIV:  return "DIV";
        case OP_MOV:  return "MOV";
        case OP_LEA:  return "LEA";
        case OP_PUSH: return "PUSH";
        case OP_POP:  return "POP";
        case OP_RET:  return "RET";
        case OP_JMP:  return "JMP";
        case OP_JCC:  return "JCC";
        case OP_CALL: return "CALL";
        case OP_OTHER:return "OTHER";
        default:      return "UNKNOWN";
    }
}

// --- Cycle model (simple). You can later swap to per-arch tables.
static long op_cycles(Op op) {
    switch (op) {
        case OP_ADD:  return 1;
        case OP_SUB:  return 1;
        case OP_MUL:  return 3;   // imul
        case OP_DIV:  return 24;  // idiv
        case OP_MOV:  return 1;
        case OP_LEA:  return 3;
        case OP_PUSH: return 1;
        case OP_POP:  return 1;
        case OP_RET:  return 1;
        case OP_JMP:  return 1;   // base cost
        case OP_JCC:  return 1;   // base cost (penalty added separately)
        case OP_CALL: return 3;
        case OP_OTHER:return 0;
        default:      return 0;
    }
}

typedef struct {
    long op_counts[OP_COUNT];
    long cat_counts[CAT_COUNT];
    long total_instructions;
    long total_cycles_est;

    // control-flow-ish stats
    long labels;
    long basic_blocks;
    long branches;     // jmp + jcc
    long calls;
    long rets;

    // loop heuristic
    long loops_detected;

    // hazards / suggestions
    long dep_risks;
    long branch_penalties;  // added cycles from branch penalties

    char suggestions[MAX_SUGG];
} Stats;

typedef struct {
    char name[128];
    long line_no;
} Label;

static void stats_init(Stats* s) {
    memset(s, 0, sizeof(*s));
    s->suggestions[0] = '\0';
}

static void append_suggestion(Stats* s, const char* msg) {
    size_t cur = strlen(s->suggestions);
    size_t add = strlen(msg);
    if (cur + add + 2 >= sizeof(s->suggestions)) return;
    strcat(s->suggestions, msg);
    strcat(s->suggestions, "\n");
}

static void rstrip(char* s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n-1] == '\n' || s[n-1] == '\r' || isspace((unsigned char)s[n-1]))) {
        s[n-1] = '\0';
        n--;
    }
}

static char* lskip(char* s) {
    while (*s && isspace((unsigned char)*s)) s++;
    return s;
}

static void strip_comment_hash(char* s) {
    for (char* p = s; *p; p++) {
        if (*p == '#') { *p = '\0'; return; }
    }
}

static void tolower_inplace(char* s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static int ends_with_colon(const char* s) {
    size_t n = strlen(s);
    return (n > 0 && s[n-1] == ':');
}

// Get first token (mnemonic) and remainder (operands pointer)
static int split_mnemonic_operands(char* line, char* mnemonic, size_t msz, char** operands_out) {
    line = lskip(line);
    if (*line == '\0') return 0;

    size_t i = 0;
    while (line[i] && !isspace((unsigned char)line[i]) && i+1 < msz) {
        mnemonic[i] = line[i];
        i++;
    }
    mnemonic[i] = '\0';

    char* rest = line + i;
    rest = lskip(rest);
    *operands_out = rest;
    return 1;
}

// Extract first register-like token from operands (very heuristic, AT&T: %rax)
static int extract_first_reg(const char* ops, char* reg, size_t rsz) {
    const char* p = ops;
    while (*p) {
        if (*p == '%') {
            size_t i = 0;
            reg[i++] = '%';
            p++;
            while (*p && (isalnum((unsigned char)*p) || *p=='_') && i+1 < rsz) {
                reg[i++] = *p++;
            }
            reg[i] = '\0';
            return 1;
        }
        p++;
    }
    return 0;
}

// Extract destination register for 2-operand AT&T ops: "src, dst"
// We find last register token in the string (often dst).
static int extract_last_reg(const char* ops, char* reg, size_t rsz) {
    char last[64] = {0};
    const char* p = ops;
    while (*p) {
        if (*p == '%') {
            char tmp[64] = {0};
            size_t i = 0;
            tmp[i++] = '%';
            p++;
            while (*p && (isalnum((unsigned char)*p) || *p=='_') && i+1 < sizeof(tmp)) {
                tmp[i++] = *p++;
            }
            tmp[i] = '\0';
            strncpy(last, tmp, sizeof(last)-1);
        } else {
            p++;
        }
    }
    if (last[0]) {
        strncpy(reg, last, rsz-1);
        reg[rsz-1] = '\0';
        return 1;
    }
    return 0;
}

static int starts_with(const char* s, const char* pref) {
    return strncmp(s, pref, strlen(pref)) == 0;
}

static int is_jcc(const char* m) {
    // common conditional jumps: je/jne/jg/jge/jl/jle/ja/jb/... plus *q suffix.
    // We'll treat any mnemonic starting with 'j' except 'jmp' as JCC.
    if (!m || m[0] != 'j') return 0;
    if (starts_with(m, "jmp")) return 0;
    return 1;
}

static Op classify(const char* m) {
    if (starts_with(m, "add")) return OP_ADD;
    if (starts_with(m, "sub")) return OP_SUB;
    if (starts_with(m, "imul") || starts_with(m, "mul")) return OP_MUL;
    if (starts_with(m, "idiv") || starts_with(m, "div")) return OP_DIV;
    if (starts_with(m, "mov")) return OP_MOV;
    if (starts_with(m, "lea")) return OP_LEA;
    if (starts_with(m, "push")) return OP_PUSH;
    if (starts_with(m, "pop")) return OP_POP;
    if (starts_with(m, "ret")) return OP_RET;
    if (starts_with(m, "call")) return OP_CALL;
    if (starts_with(m, "jmp")) return OP_JMP;
    if (is_jcc(m)) return OP_JCC;
    return OP_OTHER;
}

static Category categorize(Op op) {
    switch (op) {
        case OP_ADD: case OP_SUB: case OP_MUL: case OP_DIV:
            return CAT_ARITH;
        case OP_MOV: case OP_LEA:
            return CAT_MEM;
        case OP_JMP: case OP_JCC: case OP_CALL: case OP_RET:
            return CAT_CONTROL;
        case OP_PUSH: case OP_POP:
            return CAT_STACK;
        default:
            return CAT_OTHER;
    }
}

static int find_label(const Label* labels, int n, const char* name, long* line_no_out) {
    for (int i = 0; i < n; i++) {
        if (strcmp(labels[i].name, name) == 0) {
            if (line_no_out) *line_no_out = labels[i].line_no;
            return 1;
        }
    }
    return 0;
}

// Extract jump target label from operands, e.g. " .L2" or ".L2"
static int extract_jump_target(const char* ops, char* target, size_t tsz) {
    const char* p = ops;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p == '\0') return 0;

    // copy until whitespace or comma
    size_t i = 0;
    while (*p && !isspace((unsigned char)*p) && *p != ',' && i+1 < tsz) {
        target[i++] = *p++;
    }
    target[i] = '\0';
    return (i > 0);
}

static void print_human(const char* path, const Stats* s) {
    printf("=== %s ===\n", path);

    // ops
    Op ops[] = {OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOV, OP_LEA, OP_PUSH, OP_POP, OP_CALL, OP_JMP, OP_JCC, OP_RET, OP_OTHER};
    size_t on = sizeof(ops)/sizeof(ops[0]);
    for (size_t i = 0; i < on; i++) {
        Op op = ops[i];
        if (s->op_counts[op] > 0) {
            printf("%-5s %ld\n", op_name(op), s->op_counts[op]);
        }
    }

    printf("\nInstruction Mix:\n");
    long total = s->total_instructions ? s->total_instructions : 1;
    for (int c = 0; c < CAT_COUNT; c++) {
        double pct = 100.0 * (double)s->cat_counts[c] / (double)total;
        printf("  %-10s %ld (%.1f%%)\n", cat_name((Category)c), s->cat_counts[c], pct);
    }

    printf("\nControl/Structure:\n");
    printf("  Labels         = %ld\n", s->labels);
    printf("  Basic Blocks   = %ld\n", s->basic_blocks);
    printf("  Branches       = %ld\n", s->branches);
    printf("  Calls          = %ld\n", s->calls);
    printf("  Returns        = %ld\n", s->rets);
    printf("  Loops (heur.)  = %ld\n", s->loops_detected);
    printf("  Dep Risks      = %ld\n", s->dep_risks);

    printf("\nTotals:\n");
    printf("  Total Instructions = %ld\n", s->total_instructions);
    printf("  Total Cycles (est) = %ld (includes branch penalties: +%ld)\n",
           s->total_cycles_est, s->branch_penalties);

    if (s->suggestions[0]) {
        printf("\nOptimization Suggestions:\n%s", s->suggestions);
    } else {
        printf("\nOptimization Suggestions:\n  (none detected)\n");
    }
}

static void print_json(const char* path, const Stats* s) {
    printf("{\n");
    printf("  \"file\": \"%s\",\n", path);
    printf("  \"total_instructions\": %ld,\n", s->total_instructions);
    printf("  \"total_cycles_est\": %ld,\n", s->total_cycles_est);

    printf("  \"ops\": {\n");
    for (int i = 0; i < OP_COUNT; i++) {
        printf("    \"%s\": %ld%s\n", op_name((Op)i), s->op_counts[i], (i+1<OP_COUNT?",":""));
    }
    printf("  },\n");

    printf("  \"mix\": {\n");
    for (int c = 0; c < CAT_COUNT; c++) {
        printf("    \"%s\": %ld%s\n", cat_name((Category)c), s->cat_counts[c], (c+1<CAT_COUNT?",":""));
    }
    printf("  },\n");

    printf("  \"structure\": {\n");
    printf("    \"labels\": %ld,\n", s->labels);
    printf("    \"basic_blocks\": %ld,\n", s->basic_blocks);
    printf("    \"branches\": %ld,\n", s->branches);
    printf("    \"calls\": %ld,\n", s->calls);
    printf("    \"returns\": %ld,\n", s->rets);
    printf("    \"loops_detected\": %ld,\n", s->loops_detected);
    printf("    \"dep_risks\": %ld\n", s->dep_risks);
    printf("  },\n");

    // suggestions as array-ish lines
    printf("  \"suggestions\": [\n");
    if (s->suggestions[0]) {
        // print each line as JSON string
        char copy[MAX_SUGG];
        strncpy(copy, s->suggestions, sizeof(copy)-1);
        copy[sizeof(copy)-1] = '\0';

        int first = 1;
        char* line = strtok(copy, "\n");
        while (line) {
            printf("    %s\"%s\"\n", first ? "" : ",", line);
            first = 0;
            line = strtok(NULL, "\n");
        }
    }
    printf("  ]\n");
    printf("}\n");
}

static void usage(const char* prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s <file.s>\n"
        "  %s --json <file.s>\n", prog, prog);
}

int main(int argc, char** argv) {
    int json = 0;
    const char* path = NULL;

    if (argc == 2) {
        path = argv[1];
    } else if (argc == 3 && strcmp(argv[1], "--json") == 0) {
        json = 1;
        path = argv[2];
    } else {
        usage(argv[0]);
        return 1;
    }

    FILE* f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "Error: cannot open '%s': %s\n", path, strerror(errno));
        return 1;
    }

    Stats st;
    stats_init(&st);

    Label labels[MAX_LABELS];
    int nlabels = 0;

    // Track previous instruction for optimizations/hazards
    char prev_mnemonic[MAX_TOK] = {0};
    char prev_ops[MAX_LINE] = {0};
    char prev_written_reg[64] = {0};  // destination reg written by prev instruction (heuristic)
    char prev_push_reg[64] = {0};

    char line[MAX_LINE];
    long line_no = 0;
    long last_bb_boundary = -999999;

    // First pass: we’ll collect labels with line numbers while also doing analysis (single pass)
    // This works for loop heuristic because backward jumps refer to earlier labels (already seen).
    while (fgets(line, sizeof(line), f)) {
        line_no++;

        rstrip(line);
        strip_comment_hash(line);

        char* p = lskip(line);
        if (*p == '\0') continue;

        // Directives
        if (*p == '.') continue;

        // Labels
        if (ends_with_colon(p)) {
            st.labels++;
            if (nlabels < MAX_LABELS) {
                // remove trailing ':'
                p[strlen(p)-1] = '\0';
                strncpy(labels[nlabels].name, p, sizeof(labels[nlabels].name)-1);
                labels[nlabels].name[sizeof(labels[nlabels].name)-1] = '\0';
                labels[nlabels].line_no = line_no;
                nlabels++;
            }
            // label starts a new basic block
            if (line_no != last_bb_boundary) {
                st.basic_blocks++;
                last_bb_boundary = line_no;
            }
            continue;
        }

        // Parse mnemonic + operands
        char mnemonic[MAX_TOK];
        char* ops = NULL;
        if (!split_mnemonic_operands(p, mnemonic, sizeof(mnemonic), &ops)) continue;
        tolower_inplace(mnemonic);

        Op op = classify(mnemonic);
        Category cat = categorize(op);

        st.op_counts[op]++;
        st.cat_counts[cat]++;
        st.total_instructions++;
        st.total_cycles_est += op_cycles(op);

        // Control-flow stats + BB boundaries
        if (op == OP_CALL) st.calls++;
        if (op == OP_RET)  st.rets++;

        if (op == OP_JMP || op == OP_JCC) {
            st.branches++;

            // Heuristic branch penalty: assume conditional branches incur 3 cycles penalty
            // (tunable; make this arch-specific later)
            if (op == OP_JCC) {
                st.branch_penalties += 3;
                st.total_cycles_est += 3;
            }

            // branch ends a basic block (next instruction starts new BB)
            st.basic_blocks++;
            last_bb_boundary = line_no + 1;

            // Loop heuristic: if jump target label exists and is earlier -> loop
            char target[128];
            if (extract_jump_target(ops, target, sizeof(target))) {
                long target_line = 0;
                if (find_label(labels, nlabels, target, &target_line)) {
                    if (target_line < line_no) {
                        st.loops_detected++;
                        char msg[256];
                        snprintf(msg, sizeof(msg),
                                 "- Loop detected: jump from line %ld back to label '%s' (line %ld)",
                                 line_no, target, target_line);
                        append_suggestion(&st, msg);
                    }
                }
            }
        }

        // --- Optimization suggestions / hazards ---
        // 1) Redundant MOV chain: mov A, B; mov B, C
        if (op == OP_MOV) {
            char dst[64] = {0};
            char src[64] = {0};

            extract_first_reg(ops, src, sizeof(src));
            extract_last_reg(ops, dst, sizeof(dst));

            if (prev_mnemonic[0] && strcmp(prev_mnemonic, "mov") == 0) {
                char prev_src[64] = {0}, prev_dst[64] = {0};
                extract_first_reg(prev_ops, prev_src, sizeof(prev_src));
                extract_last_reg(prev_ops, prev_dst, sizeof(prev_dst));

                if (prev_dst[0] && src[0] && strcmp(prev_dst, src) == 0) {
                    char msg[256];
                    snprintf(msg, sizeof(msg),
                             "- Redundant MOV chain: 'mov %s, %s' then 'mov %s, %s' (consider direct move)",
                             prev_src[0]?prev_src:"<src>", prev_dst,
                             src, dst[0]?dst:"<dst>");
                    append_suggestion(&st, msg);
                }
            }

            // record written reg (dst) for dependency heuristic
            if (dst[0]) strncpy(prev_written_reg, dst, sizeof(prev_written_reg)-1);
            else prev_written_reg[0] = '\0';
        } else if (op == OP_ADD || op == OP_SUB || op == OP_MUL || op == OP_DIV || op == OP_LEA) {
            // for 2-operand ops, treat last reg as written destination (heuristic)
            char dst[64] = {0};
            if (extract_last_reg(ops, dst, sizeof(dst))) {
                strncpy(prev_written_reg, dst, sizeof(prev_written_reg)-1);
            } else {
                prev_written_reg[0] = '\0';
            }
        } else {
            prev_written_reg[0] = '\0';
        }

        // 2) push r; pop r  => no-op
        if (op == OP_PUSH) {
            char r[64] = {0};
            if (extract_first_reg(ops, r, sizeof(r))) {
                strncpy(prev_push_reg, r, sizeof(prev_push_reg)-1);
            } else prev_push_reg[0] = '\0';
        }
        if (op == OP_POP) {
            char r[64] = {0};
            extract_first_reg(ops, r, sizeof(r));
            if (prev_mnemonic[0] && strcmp(prev_mnemonic, "push") == 0 && prev_push_reg[0] && r[0]
                && strcmp(prev_push_reg, r) == 0) {
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "- Stack no-op: 'push %s' followed by 'pop %s' (removable if flags/ABI allow)",
                         prev_push_reg, r);
                append_suggestion(&st, msg);
            }
        }

        // 3) Dependency risk: if current operands reference prev_written_reg
        if (prev_written_reg[0]) {
            // naive: if ops contains prev_written_reg, flag risk
            if (ops && strstr(ops, prev_written_reg)) {
                st.dep_risks++;
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "- Dependency risk near line %ld: uses %s immediately after it was written",
                         line_no, prev_written_reg);
                append_suggestion(&st, msg);
            }
        }

        // update prev instruction
        strncpy(prev_mnemonic, mnemonic, sizeof(prev_mnemonic)-1);
        strncpy(prev_ops, ops ? ops : "", sizeof(prev_ops)-1);
    }

    fclose(f);

    if (json) print_json(path, &st);
    else print_human(path, &st);

    return 0;
}

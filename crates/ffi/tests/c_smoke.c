#include "airgraph.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(AgResult) == sizeof(uint32_t), "result width");
_Static_assert(sizeof(AgAddress) == 20, "address layout");
_Static_assert(sizeof(((AgEvent *)0)->position_counter) == 8, "position width");
_Static_assert(AG_POLL_WARNING == 24, "warning event kind");
_Static_assert(AG_PAYLOAD_COMPLETE == 31, "payload completion event kind");
_Static_assert(AG_CONVERSATION_FORGOTTEN == 32, "listener forget event kind");
_Static_assert(AG_EMISSION_BLOCKED == 33, "blocked emission event kind");

static void assert_state(const char *path) {
    AgNodeOptions opts = {0};
    AgNodeStatus status = {0};
    AgNode *node = NULL;
    const AgEvent *event = NULL;
    const AgSessionSlots *slots = NULL;
    opts.state_path = (AgBytes){(const uint8_t *)path, (uint32_t)strlen(path)};
    opts.read_depth = 4;
    opts.minimum_depth = 4;
    opts.create = 1;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(!ag_last_error(NULL) && !ag_last_error(node));
    assert(ag_poll_event(node, 0, &event) == AG_NO_EVENT && !event);
    assert(strstr(ag_last_error(node), "no event available"));
    assert(ag_node_status(node, &status) == AG_OK && !status.online);
    uint64_t conversations = 1;
    assert(ag_list_conversations(node, NULL, 0, &conversations) == AG_OK);
    assert(conversations == 0);
    assert(!ag_last_error(node));
    const uint8_t unknown[32] = {0};
    assert(ag_forget_conversation(node, (AgBytes){unknown, 31}) == AG_INVALID_INPUT);
    assert(ag_forget_conversation(node, (AgBytes){unknown, sizeof(unknown)}) == AG_OK);
    assert(ag_set_emission_policy(node, (AgBytes){unknown, sizeof(unknown)}, AG_EMIT_BATCH, 2, 0) == AG_INVALID_INPUT);
    assert(ag_flush_emission_queue(node, (AgBytes){unknown, 31}) == AG_INVALID_INPUT);
    assert(ag_forget_conversation(node, (AgBytes){unknown, sizeof(unknown)}) == AG_OK);
    assert(ag_poll_event(node, 0, &event) == AG_NO_EVENT && !event);
    assert(ag_node_session_slots(node, &slots) == AG_OK && slots);
    assert(ag_node_start(node) == AG_OK);
    assert(ag_node_status(node, &status) == AG_OK && status.online);
    assert(ag_set_airplane(node, 1) == AG_OK);
    assert(ag_node_stop(node) == AG_OK);
    assert(ag_poll_event(node, 0, &event) == AG_OK && event);
    ag_node_free(node);
    assert(slots->mover_count == 0 && !slots->movers);
    ag_session_slots_free(slots);
    assert(event->kind == AG_OFFLINE && event->airplane == 1);
    assert(event->payload.len == 0 && !event->payload.data);
    assert(!ag_event_session_slots(event));
    ag_event_free(event);
    opts.create = 0;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(ag_node_status(node, &status) == AG_OK && status.airplane);
    assert(!status.online && status.bound.family == 0);
    ag_node_free(node);
}

static void assert_payload_complete(const char *path, const char *reference) {
    static const char payload[] = "C payload completion";
    uint8_t expected[32];
    FILE *file = fopen(reference, "rb");
    assert(file && fread(expected, 1, sizeof(expected), file) == sizeof(expected));
    assert(fgetc(file) == EOF && fclose(file) == 0);
    AgNodeOptions opts = {0};
    opts.state_path = (AgBytes){(const uint8_t *)path, (uint32_t)strlen(path)};
    opts.read_depth = 4;
    opts.minimum_depth = 4;
    AgNode *node = NULL;
    AgResult opened = ag_node_open(&opts, &node);
    if (opened != AG_OK) fprintf(stderr, "%s\n", ag_last_error(NULL));
    assert(opened == AG_OK && node);
    assert(ag_node_start(node) == AG_OK);
    unsigned arrivals = 0, messages = 0, completions = 0;
    for (unsigned i = 0; i < 100 && !completions; i++) {
        const AgEvent *event = NULL;
        AgResult result = ag_poll_event(node, 20, &event);
        if (result == AG_NO_EVENT) continue;
        assert(result == AG_OK && event);
        if (event->kind == AG_PIECE_ARRIVED) {
            assert(memcmp(event->blob_id, expected, sizeof(expected)) == 0);
            arrivals++;
        }
        if (event->kind == AG_MESSAGE) {
            assert(event->payload.len == sizeof(payload) - 1);
            assert(memcmp(event->payload.data, payload, sizeof(payload) - 1) == 0);
            messages++;
        }
        if (event->kind == AG_PAYLOAD_COMPLETE) {
            assert(memcmp(event->blob_id, expected, sizeof(expected)) == 0);
            assert(event->command_id == UINT64_MAX);
            assert(event->payload.len == 0 && !event->payload.data);
            completions++;
        }
        ag_event_free(event);
    }
    assert(arrivals == 1 && messages == 1);
    assert(completions == 1 && "normal ag_poll_event missed AG_PAYLOAD_COMPLETE");
    assert(ag_node_stop(node) == AG_OK);
    ag_node_free(node);
    puts("PAYLOAD COMPLETE ABI PASS");
}

static void assert_census_pressure(const char *path) {
    AgNodeOptions opts = {0};
    opts.state_path = (AgBytes){(const uint8_t *)path, (uint32_t)strlen(path)};
    opts.read_depth = 4;
    opts.minimum_depth = 4;
    AgNode *node = NULL;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(ag_node_start(node) == AG_OK);
    const AgEvent *event = NULL;
    assert(ag_poll_event(node, 0, &event) == AG_OK && event);
    assert(event->kind == AG_CENSUS_PRESSURE && event->read_depth == 1);
    assert(event->observed_heartbeats == 0 && event->observed_shelves == 1);
    assert(event->has_expected && event->expected_denominator == 1);
    assert(event->payload.len == 1 && event->payload.data[0] == 1);
    ag_event_free(event);
    assert(ag_node_stop(node) == AG_OK);
    ag_node_free(node);
    puts("CENSUS PRESSURE ABI PASS");
}

static void assert_emission_policy(const char *path) {
    AgNodeOptions opts = {0};
    opts.state_path = (AgBytes){(const uint8_t *)path, (uint32_t)strlen(path)};
    opts.read_depth = 4;
    opts.minimum_depth = 4;
    AgNode *node = NULL;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    AgConversation row = {0};
    uint64_t count = 0;
    assert(ag_list_conversations(node, &row, 1, &count) == AG_OK && count == 1);
    AgBytes conv = {row.conv_id, sizeof(row.conv_id)};
    assert(ag_set_emission_policy(node, conv, AG_EMIT_QUIET, 0, 60) == AG_OK);
    const AgBytes content = {(const uint8_t *)"queued through C", 16};
    assert(ag_publish(node, conv, content) == AG_OK);
    ag_node_free(node);
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(ag_flush_emission_queue(node, conv) == AG_OK);
    assert(ag_set_emission_policy(node, conv, AG_EMIT_NOW, 0, 0) == AG_OK);
    ag_node_free(node);
    puts("EMISSION POLICY ABI PASS");
}

int main(int argc, char **argv) {
    assert(argc >= 2 && argc <= 5);
    assert(ag_node_start(NULL) == AG_INVALID_INPUT);
    assert(strstr(ag_last_error(NULL), "ag_node_start"));
    ag_event_free(NULL);
    ag_session_slots_free(NULL);
    assert(!ag_event_session_slots(NULL));
    assert(strstr(ag_last_error(NULL), "ag_node_start"));
    assert_state(argv[1]);
    if (argc == 3) assert_census_pressure(argv[2]);
    if (argc >= 4) assert_payload_complete(argv[2], argv[3]);
    if (argc == 5) assert_emission_policy(argv[4]);
    puts("ABI PASS");
    return 0;
}

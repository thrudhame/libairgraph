#include "airgraph.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(AgResult) == sizeof(uint32_t), "result width");
_Static_assert(sizeof(AgAddress) == 20, "address layout");
_Static_assert(sizeof(((AgEvent *)0)->position_counter) == 8, "position width");
_Static_assert(AG_POLL_WARNING == 24, "warning event kind");

static void assert_state(const char *path) {
    AgNodeOptions opts = {0};
    AgNodeStatus status = {0};
    AgNode *node = NULL;
    const AgEvent *event = NULL;
    opts.state_path = (AgBytes){(const uint8_t *)path, (uint32_t)strlen(path)};
    opts.read_depth = 4;
    opts.minimum_depth = 4;
    opts.create = 1;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(!ag_last_error(NULL) && !ag_last_error(node));
    assert(ag_poll_event(node, 0, &event) == AG_NO_EVENT && !event);
    assert(strstr(ag_last_error(node), "no event available"));
    assert(ag_node_status(node, &status) == AG_OK && !status.online);
    assert(!ag_last_error(node));
    assert(ag_node_start(node) == AG_OK);
    assert(ag_node_status(node, &status) == AG_OK && status.online);
    assert(ag_set_airplane(node, 1) == AG_OK);
    assert(ag_node_stop(node) == AG_OK);
    assert(ag_poll_event(node, 0, &event) == AG_OK && event);
    ag_node_free(node);
    assert(event->kind == AG_OFFLINE && event->airplane == 1);
    assert(event->payload.len == 0 && !event->payload.data);
    ag_event_free(event);
    opts.create = 0;
    assert(ag_node_open(&opts, &node) == AG_OK && node);
    assert(ag_node_status(node, &status) == AG_OK && status.airplane);
    assert(!status.online && status.bound.family == 0);
    ag_node_free(node);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    assert(ag_node_start(NULL) == AG_INVALID_INPUT);
    assert(strstr(ag_last_error(NULL), "ag_node_start"));
    ag_event_free(NULL);
    assert(strstr(ag_last_error(NULL), "ag_node_start"));
    assert_state(argv[1]);
    puts("ABI PASS");
    return 0;
}

#!/usr/bin/env python3
#
# app/manager/dashboard.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The dashboard widgets, their default places and the check of a saved layout."""

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    ValidationError,
    field_validator,
    model_validator,
)

COLUMNS = 12
MIN_SIZE = 2
MAX_HEIGHT = 40
MAX_ROW = 200
# In default reading order: three per row. The ids are stored, so none is ever renamed.
WIDGETS = {
    "setup": "Setup",
    "ownership": "Installation ownership",
    "interface": "Management interface",
    "transfer": "Configuration transfer",
    "engines": "Mail engines",
    "services": "Optional services",
    "queue": "Mail queue and delivery",
    "certificate": "Certificates",
    "storage": "Storage",
}
ALL_TENANTS_ONLY = frozenset({"setup", "ownership", "certificate"})


class Placement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    x: StrictInt = Field(ge=0, le=COLUMNS - MIN_SIZE)
    y: StrictInt = Field(ge=0, le=MAX_ROW)
    w: StrictInt = Field(ge=MIN_SIZE, le=COLUMNS)
    h: StrictInt = Field(ge=MIN_SIZE, le=MAX_HEIGHT)
    visible: StrictBool

    @field_validator("id")
    @classmethod
    def known(cls, value: str) -> str:
        if value not in WIDGETS:
            message = "Unknown widget"
            raise ValueError(message)
        return value

    @model_validator(mode="after")
    def inside(self):
        if self.x + self.w > COLUMNS:
            message = "Widget is wider than the grid"
            raise ValueError(message)
        return self


class Layout(BaseModel):
    model_config = ConfigDict(extra="forbid")

    widgets: list[Placement] = Field(max_length=len(WIDGETS))

    @model_validator(mode="after")
    def unique(self):
        if len({item.id for item in self.widgets}) != len(self.widgets):
            message = "Widget listed twice"
            raise ValueError(message)
        return self


def _default(index: int, widget_id: str) -> dict:
    return {"id": widget_id, "x": index % 3 * 4, "y": index // 3 * 4, "w": 4, "h": 4, "visible": True}


def arranged(saved: str | None, *, all_tenants: bool) -> list[dict]:
    """The widgets this account may see in reading order; what is not saved keeps its default place."""
    stored = {}
    if saved:
        try:
            stored = {item.id: item.model_dump() for item in Layout.model_validate_json(saved).widgets}
        except ValidationError:
            stored = {}
    items = [
        {**stored.get(widget_id, _default(index, widget_id)), "label": label}
        for index, (widget_id, label) in enumerate(WIDGETS.items())
        if all_tenants or widget_id not in ALL_TENANTS_ONLY
    ]
    return sorted(items, key=lambda item: (item["y"], item["x"]))

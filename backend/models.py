"""Product validation rules, shared by the REST API and the MCP server."""

import math
import unicodedata
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

MAX_PRICE = 10_000_000  # PKR
MAX_STOCK = 1_000_000


def _clean_label(value: str) -> str:
    """Names/categories: one line of visible text (blocks log forging and invisible names)."""
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        raise ValueError("must not contain control characters such as newlines or tabs")
    if not any(not ch.isspace() and unicodedata.category(ch) != "Cf" for ch in value):
        raise ValueError("must contain visible characters")
    return value


def _clean_price(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("must be a finite number")
    if round(value * 100) != round(value * 100, 6):
        raise ValueError("must have at most 2 decimal places")
    return round(value, 2)


Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100), AfterValidator(_clean_label)]
Category = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50), AfterValidator(_clean_label)]
Description = Annotated[str, StringConstraints(max_length=500)]
Price = Annotated[float, Field(ge=0.01, le=MAX_PRICE, strict=True, allow_inf_nan=False), AfterValidator(_clean_price)]
Stock = Annotated[int, Field(ge=0, le=MAX_STOCK, strict=True)]


class ProductIn(BaseModel):
    """Body for creating a product."""

    model_config = ConfigDict(extra="forbid")

    name: Name
    category: Category
    price: Price
    stock: Stock
    description: Description = ""


class Product(BaseModel):
    """A stored product, as returned to clients."""

    id: str
    name: str
    category: str
    price: float
    stock: int
    description: str = ""
    createdAt: str
    updatedAt: str


class ProductList(BaseModel):
    """A page of products, as returned by the MCP list tool."""

    notice: str
    total: int
    limit: int
    offset: int
    products: list[Product]


class DeleteResult(BaseModel):
    deleted: Product


UPDATABLE = ("name", "category", "price", "stock", "description")


class ProductUpdate(BaseModel):
    """Body for a partial update. Only the fields sent are changed; null and empty updates are rejected."""

    model_config = ConfigDict(extra="forbid")

    name: Name | None = None
    category: Category | None = None
    price: Price | None = None
    stock: Stock | None = None
    description: Description | None = None

    @model_validator(mode="after")
    def _check(self) -> "ProductUpdate":
        nulls = [f for f in self.model_fields_set if getattr(self, f) is None]
        if nulls:
            raise ValueError(f"null is not allowed for: {', '.join(sorted(nulls))}")
        if not self.model_fields_set:
            raise ValueError(f"Nothing to update: send at least one of {', '.join(UPDATABLE)}")
        return self

    def changes(self) -> dict:
        return self.model_dump(include=self.model_fields_set)

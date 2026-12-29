from rest_framework.pagination import PageNumberPagination


class PageSizePagination(PageNumberPagination):
    """Pages of PAGE_SIZE, or as many as `?page_size=` asks for, up to 100."""

    page_size_query_param = 'page_size'
    max_page_size = 100

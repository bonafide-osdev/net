#ifndef _HEADER_CPP_LIST_
#ifndef __cplusplus
#error This file is a c++ header
#else

template< typename T >
class list;

template< typename T >
class _listNode
{
public:
	_listNode( T& obj ) : data(obj), next(NULL)
	{}
	T data;
	_listNode<T>* next;
};

template< typename T >
class list
{
public:
	_listNode<T>* GetNodes( void )
	{
		return First;
	}
	T* GetFirst( void )
	{
		if( First )
			return First->data;
		else
			return NULL;
	}
	void Add( T& obj )
	{
		_listNode<T>* Node = new _listNode<T>(obj);
		Node->next = NULL;
		if( Last )
		{
			Last->next = Node;
		}
		else
		{
			First = Node;
		}
		Last = Node;
	}
	template< typename compare_t >
	bool Remove( compare_t& obj )
	{
		_listNode<T>* Node = First;
		if( Node->data == obj )
		{
			if( Last == First )
				Last = NULL;
			First = Node->next;
			delete Node;
			return true;
		}
		while( Node->next )
		{
			if( Node->next->data == obj )
			{
				if( Node->next == Last )
					Last = Node;
				delete Node->next;
				Node->next = Node->next->next;
				return true;
			}
			Node = Node->next;
		}
		return false;
	}
	template< typename compare_t >
	T* Find( compare_t& obj )
	{
		_listNode<T>* Node = First;
		while( Node )
		{
			if( Node->data == obj )
				return &Node->data;
			Node = Node->next;
		}
		return NULL;
	}
private:
	_listNode<T>* First;
	_listNode<T>* Last;
};


#endif // ndef __cplusplus
#endif // ndef _HEADER_CPP_LIST_
